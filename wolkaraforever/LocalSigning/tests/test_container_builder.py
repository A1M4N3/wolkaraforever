"""ContainerBuilder.c against its specification, platform/tools/build_signed_container.py --sign none.

Every fixture runs through both: an accepted one must produce byte-identical containers,
a rejected one the same message. Host-only (cc, POSIX); no signing, no device.

WF_CONTAINER_GOLDEN may name a directory holding a real executable and its capture
(local only, never committed): wow-*-exe, capture-*.bin and final.unsigned.dylib, the
container the Python tool built from that pair.
"""
import importlib.util
import os
import pathlib
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True   # platform/ stays exactly as vendored, caches included
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOL = ROOT / 'platform/tools/build_signed_container.py'
PAGE = 0x4000

# The platform suite's synthetic guest, so both builders are fed the fixture upstream tests with.
_spec = importlib.util.spec_from_file_location('platform_container_tests', ROOT / 'platform/tests/test_build_signed_container.py')
_platform_tests = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_platform_tests)
guest, BASE = _platform_tests.guest, _platform_tests.BASE

TEXT_CMD = 32                      # __TEXT is the guest's first load command
DATA_CMD = TEXT_CMD + 72 + 80      # then __DATA with __mod_init_func
LINKEDIT_CMD = DATA_CMD + 72 + 80


def patched(data, offset, fmt, *values):
    data = bytearray(data)
    struct.pack_into(fmt, data, offset, *values)
    return bytes(data)


def fat(thin, entries, wide=False):
    """A fat file whose entries are (cputype, cpusubtype, offset, size); thin is placed at 2 pages."""
    header = struct.pack('>II', 0xCAFEBABF if wide else 0xCAFEBABE, len(entries))
    for cpu, sub, offset, size in entries:
        header += struct.pack('>iiQQII', cpu, sub, offset, size, 14, 0) if wide else struct.pack('>iiIII', cpu, sub, offset, size, 14)
    return header.ljust(2 * PAGE, b'\0') + thin


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix='container-builder-'))
        cls.driver = cls.tmp / 'container_builder_driver'
        cc = os.environ.get('CC', 'cc').split()
        subprocess.run(cc + ['-std=c11', '-Wall', '-Wextra', '-Wpedantic', '-Wconversion', '-Wshadow', '-Werror', '-O1', '-g',
                             '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I' + str(HERE.parent),
                             str(HERE.parent / 'ContainerBuilder.c'), str(HERE / 'container_builder_driver.c'),
                             '-o', str(cls.driver)], check=True)
        cls.count = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def write(self, data):
        type(self).count += 1
        path = self.tmp / f'input-{self.count}'
        path.write_bytes(data)
        return path

    def python(self, exe, capture, platform, out):
        command = [sys.executable, str(TOOL), '--guest', str(exe), '--platform', platform, '--sign', 'none', '--output', str(out)]
        if capture: command += ['--capture', str(capture)]
        return subprocess.run(command, capture_output=True, text=True, timeout=300)

    def native(self, exe, capture, platform, out):
        return subprocess.run([str(self.driver), str(exe), str(capture) if capture else '-', platform, str(out)],
                              capture_output=True, text=True, timeout=300)

    def same(self, exe, capture=None, platform='ios', message=None):
        """Both builders agree; returns the container bytes (None when both rejected the input)."""
        exe = exe if isinstance(exe, pathlib.Path) else self.write(exe)
        if capture is not None and not isinstance(capture, pathlib.Path): capture = self.write(capture)
        work = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        py, c = self.python(exe, capture, platform, work / 'py.dylib'), self.native(exe, capture, platform, work / 'c.dylib')
        self.assertNotIn('runtime error', c.stderr)
        self.assertNotIn('AddressSanitizer', c.stderr)
        if py.returncode:
            self.assertNotEqual(c.returncode, 0, f'Python rejected ({py.stderr.strip()}) but C accepted')
            self.assertEqual(c.stderr.strip(), py.stderr.strip().removeprefix('build_signed_container: '))
            self.assertEqual(sorted(p.name for p in work.iterdir()), [], 'a rejected build left a file behind')
            if message: self.assertIn(message, c.stderr)
            return None
        self.assertEqual(c.returncode, 0, f'C rejected: {c.stderr.strip()}')
        self.assertEqual(sorted(p.name for p in work.iterdir()), ['c.dylib', 'py.dylib'])
        native = (work / 'c.dylib').read_bytes()
        self.assertTrue(native == (work / 'py.dylib').read_bytes(), 'containers differ')
        self.assertEqual((work / 'c.dylib').stat().st_mode & 0o777, 0o600)
        self.assertIsNone(message, 'expected a rejection')
        return native


class ContainerBuilderTests(Harness):

    def test_layouts_and_platforms(self):
        thin = guest()
        for platform in ('ios', 'iossimulator', 'macos'):
            with self.subTest(platform=platform):
                self.assertIsNotNone(self.same(thin, platform=platform))
        self.assertIsNotNone(self.same(guest(fat=True)))
        for wide in (False, True):
            entries = [(0x01000007, 3, 2 * PAGE, len(thin)), (0x0100000C, 2, 2 * PAGE, len(thin)),
                       (0x0100000C, 0, 2 * PAGE, len(thin))]
            with self.subTest(wide=wide):
                self.assertIsNotNone(self.same(fat(thin, entries, wide)))

    def test_on_disk_zero_fill(self):
        self.assertIsNotNone(self.same(guest(text_vmsize=3 * PAGE)))
        partial = patched(guest(text_vmsize=3 * PAGE), TEXT_CMD + 48, '<Q', 2 * PAGE - 100)
        self.assertIsNotNone(self.same(partial))
        image = bytearray(partial[:2 * PAGE - 100] + bytes(PAGE + 100))
        self.assertIsNotNone(self.same(partial, bytes(image)))
        image[3 * PAGE - 1] = 1    # a byte past filesize differs from the zero fill: all three pages rewritten
        self.same(partial, bytes(image), message='inside the rewritten range')

    def test_captures(self):
        exe = self.write(guest())
        image = bytearray(guest()[:2 * PAGE])
        self.assertIsNotNone(self.same(exe, bytes(image)))
        image[0x1000] ^= 0xFF
        self.assertIsNotNone(self.same(exe, bytes(image)))
        self.same(exe, bytes(image[:-1]), message='capture is 0x7fff bytes but __TEXT is 0x8000 bytes')
        self.same(exe, bytes(image) + b'\0', message='capture is')
        self.same(exe, b'', message='capture is 0x0 bytes')
        other = bytearray(image); other[20] ^= 1
        self.same(exe, bytes(other), message='different build')
        inside = bytearray(guest()[:2 * PAGE]); inside[PAGE + 16] ^= 0xFF
        self.same(exe, bytes(inside), message='inside the rewritten range')

    def test_rejections(self):
        thin = guest()
        cases = {
            'only executable segment is __TEXT': guest(exec_data=True),
            'must start at file offset 0': guest(text_fileoff=PAGE),
            'exceed the first 16 KiB page': guest(extra=struct.pack('<II', 0x31, PAGE) + bytes(PAGE - 8)),
            'chained fixups': guest(extra=struct.pack('<IIII', 0x80000034, 16, 0, 0)),
            'first initializer lies outside __TEXT': guest(initializer=BASE + 2 * PAGE),
            'lies outside __TEXT': guest(initializer=BASE - 8),
            'more than the runtime accepts': guest(text_vmsize=1 << 32),
            'not an arm64 Mach-O': b'\xcf\xfa\xed\xfe' + bytes(60),
            'too small for a Mach-O header': b'\xcf\xfa',
            'truncated Mach-O header': thin[:31],
            'not an arm64 Mach-O ': patched(thin, 4, '<I', 0x01000007),
            'not an executable': patched(thin, 12, '<I', 6),
            'load commands extend past the end': patched(thin, 20, '<I', len(thin)),
            'lies past sizeofcmds': patched(thin, 16, '<I', 5),
            'invalid load command 0 (cmdsize 0)': patched(thin, TEXT_CMD + 4, '<I', 0),
            'invalid load command 0 (cmdsize 156)': patched(thin, TEXT_CMD + 4, '<I', 156),
            'truncated segment command 2': patched(thin, LINKEDIT_CMD + 4, '<I', 64),
            'sections exceed its command': patched(thin, DATA_CMD + 64, '<I', 2),
            'segment __DATA lies outside the file': patched(thin, DATA_CMD + 48, '<Q', len(thin)),
            'truncated LC_SYMTAB': patched(thin, LINKEDIT_CMD + 72 + 4, '<I', 16),
            'sizeofcmds disagrees': patched(thin, 20, '<I', LINKEDIT_CMD + 72 + 24 - 32 + 8),
            'expected one __mod_init_func': patched(thin, DATA_CMD + 72 + 64, '<I', 0),
            'expected one __mod_init_func ': patched(thin, DATA_CMD + 72 + 40, '<Q', 4),
            'expected one __mod_init_func  ': patched(thin, DATA_CMD + 72 + 48, '<I', len(thin) - 4),
            'expected one __mod_init_func   ': patched(thin, TEXT_CMD + 72 + 64, '<I', 0x80000409),
            'span whole 16 KiB pages': patched(thin, TEXT_CMD + 24, '<Q', BASE + 8),
            'span whole 16 KiB pages ': patched(thin, TEXT_CMD + 48, '<Q', 3 * PAGE),
            'span whole 16 KiB pages  ': patched(thin, TEXT_CMD + 32, '<Q', 0),
            'header and load commands exceed': patched(thin, TEXT_CMD + 48, '<Q', 100),
            'no arm64 slice': fat(thin, [(0x01000007, 3, 2 * PAGE, len(thin)), (0x0100000C, 2, 2 * PAGE, len(thin))]),
            'no arm64 slice ': fat(thin, [], wide=True),
            'malformed fat header': fat(thin, [(0x0100000C, 0, 2 * PAGE, len(thin))] * 65),
            'malformed fat header ': struct.pack('>II', 0xCAFEBABE, 3) + bytes(20),
            'slice lies outside the file': fat(thin, [(0x0100000C, 0, 2 * PAGE, len(thin) + 1)]),
            'slice lies outside the file ': fat(thin, [(0x0100000C, 0, 1 << 63, 1 << 63)], wide=True),
            'truncated Mach-O header ': fat(thin, [(0x0100000C, 0, 2 * PAGE, 4)]),
        }
        for message, data in cases.items():
            with self.subTest(message.strip()):
                self.same(data, message=message.strip())

    def test_truncations(self):
        thin = guest()
        for length in list(range(0, 600, 7)) + [PAGE, 2 * PAGE, 2 * PAGE + 7, 3 * PAGE, len(thin) - 1]:
            with self.subTest(length=length):
                self.same(thin[:length])

    def test_mutations(self):
        # Deterministic: a failure names a seed that reproduces.
        rng = random.Random(0x7011A)
        thin = guest()
        hot = list(range(0, LINKEDIT_CMD + 96)) + list(range(2 * PAGE, 2 * PAGE + 8))
        for trial in range(250):
            data = bytearray(thin)
            for _ in range(rng.choice((1, 1, 2, 4))):
                data[rng.choice(hot)] = rng.choice((0, 0xFF, rng.randrange(256), data[rng.choice(hot)] ^ (1 << rng.randrange(8))))
            with self.subTest(trial=trial):
                self.same(bytes(data))

    def test_io_failures(self):
        work = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        exe = self.write(guest())
        for missing_guest, capture in ((work / 'absent', None), (exe, work / 'absent'), (work, None)):
            result = self.native(missing_guest, capture, 'ios', work / 'out.dylib')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.python(missing_guest, capture, 'ios', work / 'py.dylib').returncode, 1)
        result = self.native(exe, None, 'ios', work / 'no-such-dir' / 'out.dylib')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('temporary file', result.stderr)
        self.assertEqual(sorted(p.name for p in work.iterdir()), [])

    def test_output_is_replaced_only_on_success(self):
        work = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        out = work / 'out.dylib'
        out.write_bytes(b'old')
        self.assertNotEqual(self.native(self.write(guest(exec_data=True)), None, 'ios', out).returncode, 0)
        self.assertEqual(out.read_bytes(), b'old')
        result = self.native(self.write(guest()), None, 'ios', out)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '2 __TEXT pages, 0 rewritten at launch, first initializer at +0x4000\n')
        self.assertEqual(sorted(p.name for p in work.iterdir()), ['out.dylib'])


@unittest.skipUnless(os.environ.get('WF_CONTAINER_GOLDEN'), 'WF_CONTAINER_GOLDEN names no real executable and capture')
class RealExecutableTests(Harness):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        golden = pathlib.Path(os.environ['WF_CONTAINER_GOLDEN'])
        cls.exe = next(golden.glob('wow-*-exe'))
        cls.capture = next(golden.glob('capture-*.bin'))
        cls.expected = golden / 'final.unsigned.dylib'

    def test_final_container_matches_the_python_build(self):
        out = self.tmp / 'final.dylib'
        result = self.native(self.exe, self.capture, 'ios', out)
        self.assertEqual(result.returncode, 0, result.stderr)
        print(f'\n    {self.exe.name} + {self.capture.name[:16]}…: {result.stdout.strip()}', file=sys.stderr)
        self.assertTrue(out.read_bytes() == self.expected.read_bytes(), 'final container differs from final.unsigned.dylib')

    def test_on_disk_container_matches(self):
        self.assertIsNotNone(self.same(self.exe))


if __name__ == '__main__':
    unittest.main()
