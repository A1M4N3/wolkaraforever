#define _POSIX_C_SOURCE 200809L
#include "ContainerBuilder.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// Messages, checks and their order follow tools/build_signed_container.py,
// which is the specification: the golden test compares both outputs.
#define PAGE 0x4000u
#define CPU_ARM64 0x0100000Cu
#define CPU_SUBTYPE_ARM64E 2u
#define MH_MAGIC_64 0xFEEDFACFu
#define MH_EXECUTE 2u
#define MH_DYLIB 6u
#define FAT_MAGIC 0xCAFEBABEu
#define FAT_MAGIC_64 0xCAFEBABFu
#define LC_SEGMENT_64 0x19u
#define LC_SYMTAB 0x2u
#define LC_DYSYMTAB 0xBu
#define LC_ID_DYLIB 0xDu
#define LC_UUID 0x1Bu
#define LC_BUILD_VERSION 0x32u
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define S_MOD_INIT_FUNC_POINTERS 0x9u
#define SECTION_TYPE 0xFFu
#define VM_PROT_EXECUTE 4u
// The runtime's per-segment budget (runtime/GuestImage.c).
#define TEXT_LIMIT (UINT64_C(1) << 31)

__attribute__((format(printf, 4, 5)))
static CBStatus fail(CBStatus status, char *error, size_t size, const char *format, ...) {
    va_list args;
    va_start(args, format);
    if (error && size) vsnprintf(error, size, format, args);
    va_end(args);
    return status;
}
#define BAD(status, ...) return fail(status, error, error_size, __VA_ARGS__)

static bool within(uint64_t offset, uint64_t size, uint64_t total) {
    return offset <= total && size <= total - offset;
}
static uint32_t le32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }
static uint32_t be32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}
static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | (uint64_t)be32(p + 4); }

// SHA-256 (FIPS 180-4): the container's LC_UUID is the first 16 bytes of the image's digest,
// and no hash library may be assumed on every host this builds for.

typedef struct {
    uint32_t state[8];
    uint64_t length;
    unsigned char block[64];
    size_t used;
} SHA256;

static const uint32_t sha_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t ror(uint32_t x, unsigned n) { return x >> n | x << (32 - n); }

static void sha256_block(uint32_t state[8], const unsigned char *p) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (unsigned i = 16; i < 64; i++) {
        uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ w[i - 15] >> 3;
        uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ w[i - 2] >> 10;
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t t1 = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
        uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sha256_init(SHA256 *s) {
    static const uint32_t initial[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->state, initial, sizeof initial);
    s->length = 0;
    s->used = 0;
}

static void sha256_update(SHA256 *s, const unsigned char *p, size_t n) {
    s->length += n;
    if (s->used) {
        size_t take = n < 64 - s->used ? n : 64 - s->used;
        memcpy(s->block + s->used, p, take);
        s->used += take; p += take; n -= take;
        if (s->used < 64) return;
        sha256_block(s->state, s->block);
        s->used = 0;
    }
    for (; n >= 64; p += 64, n -= 64) sha256_block(s->state, p);
    memcpy(s->block, p, n);
    s->used = n;
}

static void sha256_final(SHA256 *s, unsigned char digest[32]) {
    uint64_t bits = s->length * 8;
    static const unsigned char pad[64] = {0x80};
    unsigned char length[8];
    for (unsigned i = 0; i < 8; i++) length[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(s, pad, s->used < 56 ? 56 - s->used : 120 - s->used);
    sha256_update(s, length, sizeof length);
    for (unsigned i = 0; i < 8; i++)
        for (unsigned j = 0; j < 4; j++) digest[4 * i + j] = (unsigned char)(s->state[i] >> (24 - 8 * j));
}

typedef struct {
    const unsigned char *bytes;
    size_t size;
    void *map;
} Mapping;

static CBStatus map_file(const char *path, Mapping *m, char *error, size_t error_size) {
    *m = (Mapping){.bytes = (const unsigned char *)"", .size = 0, .map = NULL};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) BAD(CB_ERROR_IO, "cannot open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st)) {
        int saved = errno;
        close(fd);
        BAD(CB_ERROR_IO, "cannot read %s: %s", path, strerror(saved));
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        BAD(CB_ERROR_IO, "%s is not a regular file", path);
    }
    if ((uint64_t)st.st_size > SIZE_MAX) {
        close(fd);
        BAD(CB_ERROR_IO, "%s is too large to map", path);
    }
    if (st.st_size) {
        void *map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (map == MAP_FAILED) {
            int saved = errno;
            close(fd);
            BAD(CB_ERROR_IO, "cannot map %s: %s", path, strerror(saved));
        }
        *m = (Mapping){.bytes = map, .size = (size_t)st.st_size, .map = map};
    }
    close(fd);
    return CB_OK;
}

static void unmap_file(Mapping *m) {
    if (m->map) munmap(m->map, m->size);
    m->map = NULL;
}

typedef struct {
    const unsigned char *data; // the thin arm64 slice
    uint64_t size;
    uint64_t vmaddr, vmsize, filesize; // __TEXT
    uint64_t header_size;              // mach header plus load commands
    uint64_t initializer;              // first initializer, as an offset into __TEXT
} Guest;

// The thin arm64 (not arm64e) Mach-O inside a thin or fat file.
static CBStatus arm64_slice(const unsigned char *data, uint64_t size, Guest *guest, char *error, size_t error_size) {
    if (size < 8) BAD(CB_ERROR_GUEST, "file too small for a Mach-O header");
    uint32_t magic = be32(data);
    if (magic != FAT_MAGIC && magic != FAT_MAGIC_64) {
        guest->data = data;
        guest->size = size;
        return CB_OK;
    }
    uint32_t count = be32(data + 4);
    bool wide = magic == FAT_MAGIC_64;
    uint64_t entry = wide ? 32 : 20;
    if (count > 64 || !within(8, count * entry, size)) BAD(CB_ERROR_GUEST, "malformed fat header");
    for (uint32_t i = 0; i < count; i++) {
        const unsigned char *at = data + 8 + i * entry;
        uint32_t cpu = be32(at), sub = be32(at + 4);
        uint64_t offset = wide ? be64(at + 8) : be32(at + 8), slice = wide ? be64(at + 16) : be32(at + 12);
        if (cpu == CPU_ARM64 && (sub & 0xFF) != CPU_SUBTYPE_ARM64E) {
            if (!within(offset, slice, size)) BAD(CB_ERROR_GUEST, "fat arm64 slice lies outside the file");
            guest->data = data + offset;
            guest->size = slice;
            return CB_OK;
        }
    }
    BAD(CB_ERROR_GUEST, "no arm64 slice in the fat file");
}

static void segment_name(const unsigned char *raw, char name[17]) {
    memcpy(name, raw, 16);
    name[16] = 0;
}

static CBStatus parse_guest(const unsigned char *file, uint64_t file_size, Guest *guest, char *error, size_t error_size) {
    CBStatus status = arm64_slice(file, file_size, guest, error, error_size);
    if (status) return status;
    const unsigned char *data = guest->data;
    uint64_t size = guest->size;
    if (size < 32) BAD(CB_ERROR_GUEST, "truncated Mach-O header");
    uint32_t magic = le32(data), cpu = le32(data + 4), filetype = le32(data + 12);
    uint32_t ncmds = le32(data + 16), sizeofcmds = le32(data + 20);
    if (magic != MH_MAGIC_64 || cpu != CPU_ARM64) BAD(CB_ERROR_GUEST, "not an arm64 Mach-O");
    if (filetype != MH_EXECUTE) BAD(CB_ERROR_GUEST, "not an executable (MH_EXECUTE)");
    if (!within(32, sizeofcmds, size)) BAD(CB_ERROR_GUEST, "load commands extend past the end of the file");

    uint64_t cursor = 32, end = 32 + (uint64_t)sizeofcmds;
    unsigned executables = 0, initializers = 0;
    char text_name[17] = {0};
    uint64_t text_vmaddr = 0, text_vmsize = 0, text_fileoff = 0, text_filesize = 0;
    uint64_t init_size = 0, init_offset = 0;
    for (uint32_t index = 0; index < ncmds; index++) {
        if (!within(cursor, 8, end)) BAD(CB_ERROR_GUEST, "load command %u lies past sizeofcmds", index);
        const unsigned char *lc = data + cursor;
        uint32_t cmd = le32(lc), cmdsize = le32(lc + 4);
        if (cmdsize < 8 || cmdsize % 8 || !within(cursor, cmdsize, end))
            BAD(CB_ERROR_GUEST, "invalid load command %u (cmdsize %u)", index, cmdsize);
        if (cmd == LC_DYLD_CHAINED_FIXUPS)
            BAD(CB_ERROR_GUEST, "the executable uses chained fixups; Tolkara's loader applies classic dyld info only");
        if (cmd == LC_SEGMENT_64) {
            if (cmdsize < 72) BAD(CB_ERROR_GUEST, "truncated segment command %u", index);
            char name[17];
            segment_name(lc + 8, name);
            uint64_t vmaddr = le64(lc + 24), vmsize = le64(lc + 32), fileoff = le64(lc + 40), filesize = le64(lc + 48);
            uint32_t initprot = le32(lc + 60), nsects = le32(lc + 64);
            if (nsects > (cmdsize - 72) / 80) BAD(CB_ERROR_GUEST, "segment %s sections exceed its command", name);
            if (!within(fileoff, filesize, size)) BAD(CB_ERROR_GUEST, "segment %s lies outside the file", name);
            if (initprot & VM_PROT_EXECUTE) {
                if (!executables++) {
                    memcpy(text_name, name, sizeof name);
                    text_vmaddr = vmaddr; text_vmsize = vmsize; text_fileoff = fileoff; text_filesize = filesize;
                }
            }
            for (uint32_t j = 0; j < nsects; j++) {
                const unsigned char *section = lc + 72 + 80 * (uint64_t)j;
                if ((le32(section + 64) & SECTION_TYPE) == S_MOD_INIT_FUNC_POINTERS && !initializers++) {
                    init_size = le64(section + 40);
                    init_offset = le32(section + 48);
                }
            }
        } else if (cmd == LC_SYMTAB) {
            if (cmdsize < 24) BAD(CB_ERROR_GUEST, "truncated LC_SYMTAB");
        }
        cursor += cmdsize;
    }
    if (cursor != end) BAD(CB_ERROR_GUEST, "sizeofcmds disagrees with the load commands");
    if (executables != 1 || strcmp(text_name, "__TEXT"))
        BAD(CB_ERROR_GUEST, "Local signing supports executables whose only executable segment is __TEXT");
    if (text_fileoff || !text_vmsize || text_vmsize % PAGE || text_vmaddr % PAGE || text_filesize > text_vmsize)
        BAD(CB_ERROR_GUEST, "__TEXT must start at file offset 0 and span whole 16 KiB pages");
    if (text_vmsize > TEXT_LIMIT)
        BAD(CB_ERROR_GUEST, "__TEXT is 0x%llx bytes, more than the runtime accepts", (unsigned long long)text_vmsize);
    uint64_t header_size = 32 + (uint64_t)sizeofcmds;
    if (header_size > (PAGE < text_filesize ? PAGE : text_filesize))
        BAD(CB_ERROR_GUEST, "header and load commands exceed the first 16 KiB page");
    if (initializers != 1 || init_size < 8 || init_size % 8 || !within(init_offset, 8, size))
        BAD(CB_ERROR_GUEST, "expected one __mod_init_func section with at least one initializer");
    uint64_t pointer = le64(data + init_offset);
    if (pointer < text_vmaddr || pointer - text_vmaddr >= text_vmsize)
        BAD(CB_ERROR_GUEST, "the first initializer lies outside __TEXT");
    guest->vmaddr = text_vmaddr;
    guest->vmsize = text_vmsize;
    guest->filesize = text_filesize;
    guest->header_size = header_size;
    guest->initializer = pointer - text_vmaddr;
    return CB_OK;
}

// The final image: the capture, or the on-disk __TEXT zero-filled to vmsize.

typedef struct {
    const unsigned char *capture; // NULL for the on-disk image
    const unsigned char *disk;
    uint64_t disk_size, size;
} Image;

static bool is_zero(const unsigned char *p, uint64_t n) {
    for (uint64_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

// The rewritten range ends after the last page whose final bytes differ from
// the on-disk ones; unchanged pages before that page still count as rewritten,
// as in runtime/SignedImage.c's shadow size.
static uint64_t rewritten_end(const Image *image) {
    if (!image->capture) return 0;
    uint64_t end = 0;
    for (uint64_t offset = 0; offset < image->size; offset += PAGE) {
        uint64_t on_disk = image->disk_size > offset ? image->disk_size - offset : 0;
        if (on_disk > PAGE) on_disk = PAGE;
        if (memcmp(image->capture + offset, image->disk + offset, on_disk) ||
            !is_zero(image->capture + offset + on_disk, PAGE - on_disk))
            end = offset + PAGE;
    }
    return end;
}

static const unsigned char zero_page[PAGE];

static void image_digest(const Image *image, unsigned char digest[32]) {
    SHA256 sha;
    sha256_init(&sha);
    if (image->capture) {
        sha256_update(&sha, image->capture, image->size);
    } else {
        sha256_update(&sha, image->disk, image->disk_size);
        for (uint64_t left = image->size - image->disk_size; left;) {
            uint64_t n = left < PAGE ? left : PAGE;
            sha256_update(&sha, zero_page, n);
            left -= n;
        }
    }
    sha256_final(&sha, digest);
}

static const struct { uint32_t platform, minos; } platforms[] = {
    [CB_PLATFORM_IOS] = {2, 0x110000},
    [CB_PLATFORM_IOS_SIMULATOR] = {7, 0x110000},
    [CB_PLATFORM_MACOS] = {1, 0x0E0000},
};

// Symbols sorted by name, both at the start of the image.
static const char symbol_strings[] = "\0_tolkara_container_final\0_tolkara_container_v1";
static const uint32_t symbol_names[] = {1, 1 + sizeof "_tolkara_container_final"};
#define NSYMS 2u
static const char install_name[] = "/tolkara/page-container.dylib";

typedef struct {
    unsigned char *base;
    size_t at;
} Writer;

static void put(Writer *w, const void *bytes, size_t n) {
    memcpy(w->base + w->at, bytes, n);
    w->at += n;
}
static void put8(Writer *w, uint8_t v) { w->base[w->at++] = v; }
static void put16(Writer *w, uint16_t v) {
    put8(w, (uint8_t)v);
    put8(w, (uint8_t)(v >> 8));
}
static void put32(Writer *w, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) put8(w, (uint8_t)(v >> 8 * i));
}
static void put64(Writer *w, uint64_t v) {
    put32(w, (uint32_t)v);
    put32(w, (uint32_t)(v >> 32));
}
static void put_name16(Writer *w, const char *name) {
    unsigned char field[16] = {0};
    memcpy(field, name, strlen(name));
    put(w, field, sizeof field);
}

typedef struct {
    unsigned char header[PAGE];
    unsigned char linkedit[128];
    size_t linkedit_size;
} Container;

static void build_container(const Image *image, CBPlatform platform, Container *c) {
    const uint64_t size = image->size, text_end = PAGE + size;
    const uint32_t id_size = (uint32_t)((24 + sizeof install_name + 7) & ~(size_t)7);
    const uint32_t sizeofcmds = (72 + 80) + 72 + id_size + 24 + 24 + 80 + 24;
    // text_end fits 32 bits: __TEXT is at most TEXT_LIMIT.
    const uint32_t symoff = (uint32_t)text_end, stroff = symoff + 16 * NSYMS;
    const uint32_t strsize = (uint32_t)((sizeof symbol_strings + 7) & ~(size_t)7);
    const uint64_t end = ((uint64_t)stroff + strsize + 15) & ~(uint64_t)15, linkedit_size = end - text_end;
    unsigned char uuid[32];
    image_digest(image, uuid);

    memset(c, 0, sizeof *c);
    Writer w = {c->header, 0};
    put32(&w, MH_MAGIC_64); put32(&w, CPU_ARM64); put32(&w, 0); put32(&w, MH_DYLIB);
    put32(&w, 7); put32(&w, sizeofcmds); put32(&w, 0x00100085); put32(&w, 0);

    put32(&w, LC_SEGMENT_64); put32(&w, 72 + 80); put_name16(&w, "__TEXT");
    put64(&w, 0); put64(&w, text_end); put64(&w, 0); put64(&w, text_end);
    put32(&w, 5); put32(&w, 5); put32(&w, 1); put32(&w, 0);
    put_name16(&w, "__text"); put_name16(&w, "__TEXT");
    put64(&w, PAGE); put64(&w, size); put32(&w, PAGE); put32(&w, 14);
    put32(&w, 0); put32(&w, 0); put32(&w, 0x80000400); put32(&w, 0); put32(&w, 0); put32(&w, 0);

    put32(&w, LC_SEGMENT_64); put32(&w, 72); put_name16(&w, "__LINKEDIT");
    put64(&w, text_end); put64(&w, (linkedit_size + PAGE - 1) & ~(uint64_t)(PAGE - 1));
    put64(&w, text_end); put64(&w, linkedit_size);
    put32(&w, 1); put32(&w, 1); put32(&w, 0); put32(&w, 0);

    put32(&w, LC_ID_DYLIB); put32(&w, id_size); put32(&w, 24); put32(&w, 0); put32(&w, 0x10000); put32(&w, 0x10000);
    put(&w, install_name, sizeof install_name);
    w.at += id_size - 24 - sizeof install_name;

    put32(&w, LC_BUILD_VERSION); put32(&w, 24);
    put32(&w, platforms[platform].platform); put32(&w, platforms[platform].minos); put32(&w, platforms[platform].minos);
    put32(&w, 0);

    put32(&w, LC_SYMTAB); put32(&w, 24); put32(&w, symoff); put32(&w, NSYMS); put32(&w, stroff); put32(&w, strsize);

    put32(&w, LC_DYSYMTAB); put32(&w, 80);
    put32(&w, 0); put32(&w, 0); put32(&w, 0); put32(&w, NSYMS); put32(&w, NSYMS);
    w.at += 13 * 4;

    put32(&w, LC_UUID); put32(&w, 24); put(&w, uuid, 16);

    Writer l = {c->linkedit, 0};
    for (unsigned i = 0; i < NSYMS; i++) {
        put32(&l, symbol_names[i]); put8(&l, 0x0F); put8(&l, 1); put16(&l, 0); put64(&l, PAGE);
    }
    put(&l, symbol_strings, sizeof symbol_strings);
    c->linkedit_size = (size_t)linkedit_size;
}

static bool write_all(int fd, const unsigned char *p, uint64_t n) {
    while (n) {
        size_t chunk = n < (UINT64_C(1) << 30) ? (size_t)n : (size_t)1 << 30;
        ssize_t written = write(fd, p, chunk);
        if (written < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += written;
        n -= (uint64_t)written;
    }
    return true;
}

static bool write_image(int fd, const Image *image) {
    if (image->capture) return write_all(fd, image->capture, image->size);
    if (!write_all(fd, image->disk, image->disk_size)) return false;
    for (uint64_t left = image->size - image->disk_size; left;) {
        uint64_t n = left < PAGE ? left : PAGE;
        if (!write_all(fd, zero_page, n)) return false;
        left -= n;
    }
    return true;
}

static CBStatus write_container(const char *output_path, const Container *c, const Image *image,
                                char *error, size_t error_size) {
    const char *slash = strrchr(output_path, '/');
    size_t dir = slash ? (size_t)(slash - output_path) + 1 : 0;
    static const char prefix[] = ".unsigned-XXXXXX";
    char *temporary = malloc(dir + sizeof prefix);
    if (!temporary) BAD(CB_ERROR_IO, "out of memory");
    memcpy(temporary, output_path, dir);
    memcpy(temporary + dir, prefix, sizeof prefix);
    int fd = mkstemp(temporary);
    if (fd < 0) {
        int saved = errno;
        free(temporary);
        BAD(CB_ERROR_IO, "cannot create a temporary file beside %s: %s", output_path, strerror(saved));
    }
    bool ok = write_all(fd, c->header, sizeof c->header) && write_image(fd, image) &&
              write_all(fd, c->linkedit, c->linkedit_size) && !fsync(fd);
    int saved = errno;
    if (close(fd) && ok) {
        ok = false;
        saved = errno;
    }
    if (ok && rename(temporary, output_path)) {
        ok = false;
        saved = errno;
    }
    if (!ok) unlink(temporary);
    free(temporary);
    if (!ok) BAD(CB_ERROR_IO, "cannot write %s: %s", output_path, strerror(saved));
    return CB_OK;
}

static CBStatus build(const Guest *guest, const Mapping *capture, CBPlatform platform, const char *output_path,
                      CBSummary *summary, char *error, size_t error_size) {
    Image image = {.capture = NULL, .disk = guest->data, .disk_size = guest->filesize, .size = guest->vmsize};
    if (capture) {
        if (capture->size != guest->vmsize)
            BAD(CB_ERROR_CAPTURE, "capture is 0x%llx bytes but __TEXT is 0x%llx bytes",
                (unsigned long long)capture->size, (unsigned long long)guest->vmsize);
        if (memcmp(capture->bytes, guest->data, guest->header_size))
            BAD(CB_ERROR_CAPTURE, "capture belongs to a different build of this executable");
        image.capture = capture->bytes;
    }
    uint64_t rewritten = rewritten_end(&image);
    if (guest->initializer < rewritten)
        BAD(CB_ERROR_REWRITTEN,
            "the first initializer (__TEXT+0x%llx) lies inside the rewritten range (ends at +0x%llx); "
            "Local signing cannot run this executable",
            (unsigned long long)guest->initializer, (unsigned long long)rewritten);
    Container *c = malloc(sizeof *c);
    if (!c) BAD(CB_ERROR_IO, "out of memory");
    build_container(&image, platform, c);
    CBStatus status = write_container(output_path, c, &image, error, error_size);
    free(c);
    if (status) return status;
    if (summary)
        *summary = (CBSummary){.text_pages = guest->vmsize / PAGE, .rewritten_pages = rewritten / PAGE,
                               .first_initializer = guest->initializer};
    return CB_OK;
}

CBStatus cb_build_container(const char *guest_path, const char *capture_path, CBPlatform platform,
                            const char *output_path, CBSummary *summary, char *error, size_t error_size) {
    if (!guest_path || !output_path) BAD(CB_ERROR_ARGUMENT, "no executable or no output path");
    if ((unsigned)platform >= sizeof platforms / sizeof platforms[0]) BAD(CB_ERROR_ARGUMENT, "unknown platform %d", (int)platform);
    Mapping guest_file, capture_file = {0};
    CBStatus status = map_file(guest_path, &guest_file, error, error_size);
    if (status) return status;
    Guest guest;
    status = parse_guest(guest_file.bytes, guest_file.size, &guest, error, error_size);
    if (!status && capture_path) status = map_file(capture_path, &capture_file, error, error_size);
    if (!status) status = build(&guest, capture_path ? &capture_file : NULL, platform, output_path, summary, error, error_size);
    unmap_file(&capture_file);
    unmap_file(&guest_file);
    return status;
}
