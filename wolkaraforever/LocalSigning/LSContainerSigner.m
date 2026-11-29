#import "LSContainerSigner.h"

#import <CommonCrypto/CommonCrypto.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

NSErrorDomain const LSContainerSignerErrorDomain = @"LSContainerSignerErrorDomain";
NSString *const LSPageContainerIdentifier = @"tolkara.page-container";

static BOOL ls_fail(NSError **error, LSContainerSignerError code, NSString *format, ...) NS_FORMAT_FUNCTION(3, 4);
static BOOL ls_fail(NSError **error, LSContainerSignerError code, NSString *format, ...) {
    if (error) {
        va_list ap;
        va_start(ap, format);
        NSString *message = [[NSString alloc] initWithFormat:format arguments:ap];
        va_end(ap);
        *error = [NSError errorWithDomain:LSContainerSignerErrorDomain code:code
                                 userInfo:@{NSLocalizedDescriptionKey: message}];
    }
    return NO;
}


#define LS_PAGE_BITS 14
#define LS_PAGE_SIZE (1u << LS_PAGE_BITS)
#define LS_HASH_SIZE 32 // SHA-256
#define LS_MAX_IDENT 128
#define LS_MAX_SHOWN 128 // bytes of an untrusted name (certificate, segment) shown in output

// Blob magics / types (big-endian on disk).
#define LS_MAGIC_SUPERBLOB 0xfade0cc0u
#define LS_MAGIC_CODEDIRECTORY 0xfade0c02u
#define LS_MAGIC_REQUIREMENTS 0xfade0c01u
#define LS_MAGIC_REQUIREMENT 0xfade0c00u
#define LS_MAGIC_BLOBWRAPPER 0xfade0b01u
#define LS_SLOT_REQUIREMENTS 2u
#define LS_SLOT_CMS 0x10000u
#define LS_CD_VERSION 0x20400u
#define LS_CS_EXECSEG_MAIN_BINARY 0x1u

// Mach-O constants we rely on (avoid pulling in mach-o headers so field
// offsets below stay explicit and reviewable).
#define LS_MH_MAGIC_64 0xfeedfacfu
#define LS_CPU_TYPE_ARM64 0x0100000cu
#define LS_MH_EXECUTE 0x2u
#define LS_MH_DYLIB 0x6u
#define LS_MH_BUNDLE 0x8u
#define LS_LC_SYMTAB 0x2u
#define LS_LC_DYSYMTAB 0xbu
#define LS_LC_SEGMENT_64 0x19u
#define LS_LC_CODE_SIGNATURE 0x1du
#define LS_LC_SEGMENT_SPLIT_INFO 0x1eu
#define LS_LC_DYLD_INFO 0x22u
#define LS_LC_DYLD_INFO_ONLY 0x80000022u
#define LS_LC_FUNCTION_STARTS 0x26u
#define LS_LC_DATA_IN_CODE 0x29u
#define LS_LC_DYLIB_CODE_SIGN_DRS 0x2bu
#define LS_LC_ENCRYPTION_INFO_64 0x2cu
#define LS_LC_LINKER_OPTIMIZATION_HINT 0x2eu
#define LS_LC_NOTE 0x31u
#define LS_LC_DYLD_EXPORTS_TRIE 0x80000033u
#define LS_LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define LS_LC_ATOM_INFO 0x36u
#define LS_LC_FUNCTION_VARIANTS 0x37u
#define LS_LC_FUNCTION_VARIANT_FIXUPS 0x38u
#define LS_LC_LAZY_LOAD_DYLIB_INFO 0x3au
#define LS_S_ZEROFILL 0x1u
#define LS_S_GB_ZEROFILL 0xcu
#define LS_S_THREAD_LOCAL_ZEROFILL 0x12u

// Bounds-checked reader over an immutable buffer.
typedef struct {
    const uint8_t *p;
    size_t len;
} ls_buf;

static ls_buf ls_buf_from_data(NSData *d) {
    ls_buf b = { (const uint8_t *)d.bytes, d.length };
    return b;
}

static bool ls_in_bounds(ls_buf b, size_t off, size_t n) {
    return off <= b.len && n <= b.len - off;
}


static bool ls_r32le(ls_buf b, size_t off, uint32_t *out) {
    if (!ls_in_bounds(b, off, 4)) return false;
    *out = (uint32_t)b.p[off] | ((uint32_t)b.p[off + 1] << 8) |
           ((uint32_t)b.p[off + 2] << 16) | ((uint32_t)b.p[off + 3] << 24);
    return true;
}

static bool ls_r64le(ls_buf b, size_t off, uint64_t *out) {
    uint32_t lo, hi;
    if (!ls_r32le(b, off, &lo) || !ls_r32le(b, off + 4, &hi)) return false;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return true;
}



static void ls_put32le(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void ls_put64le(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void ls_be32(NSMutableData *d, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    [d appendBytes:b length:4];
}

static void ls_be64(NSMutableData *d, uint64_t v) {
    ls_be32(d, (uint32_t)(v >> 32));
    ls_be32(d, (uint32_t)v);
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
// CC_SHA256/CC_SHA1 are deprecated in favor of CryptoKit (Swift-only); they
// remain the only C digest primitives available on both macOS and iOS.
static NSData *ls_sha256(NSData *data) {
    uint8_t md[LS_HASH_SIZE];
    CC_SHA256(data.bytes, (CC_LONG)data.length, md);
    return [NSData dataWithBytes:md length:LS_HASH_SIZE];
}

static NSData *ls_sha1(NSData *data) {
    uint8_t md[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(data.bytes, (CC_LONG)data.length, md);
    return [NSData dataWithBytes:md length:CC_SHA1_DIGEST_LENGTH];
}
#pragma clang diagnostic pop

static NSString *ls_hex(NSData *d) {
    const uint8_t *p = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

// Untrusted bytes (certificate names, Mach-O segment names, paths) made safe
// to print: printable ASCII other than the backslash is kept, every other
// byte is shown as \xNN, and input past `max` bytes is cut and marked "...".
static NSString *ls_escape_bytes(const uint8_t *p, size_t len, size_t max) {
    NSMutableString *s = [NSMutableString stringWithCapacity:MIN(len, max) + 3];
    for (size_t i = 0; i < len && i < max; i++) {
        if (p[i] >= 0x20 && p[i] < 0x7f && p[i] != '\\') [s appendFormat:@"%c", p[i]];
        else [s appendFormat:@"\\x%02x", p[i]];
    }
    if (len > max) [s appendString:@"..."];
    return s;
}

// ls_escape_bytes over the UTF-8 form of `s` (nil gives "").
static NSString *ls_escape(NSString *s, size_t max) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:YES];
    return ls_escape_bytes(d.bytes, d.length, max);
}

static bool ls_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

static NSString *ls_utc_string(NSDate *date, NSString *format) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    df.dateFormat = format;
    return [df stringFromDate:date];
}

// Identifiers and team IDs: 1-128 characters from [A-Za-z0-9._-] starting with
// a letter or digit. A conservative subset of what codesign accepts; it keeps
// control characters and separators out of CodeDirectories and logs.
static bool ls_valid_identifier(NSString *s) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *p = d.bytes;
    if (!d || d.length == 0 || d.length > LS_MAX_IDENT) return false;
    for (NSUInteger i = 0; i < d.length; i++) {
        uint8_t c = p[i], l = c | 0x20;
        bool alnum = (c >= '0' && c <= '9') || (l >= 'a' && l <= 'z');
        if (!alnum && (i == 0 || (c != '.' && c != '_' && c != '-'))) return false;
    }
    return true;
}

// Replaces `path` atomically: a temporary file in the same directory is
// written, synced and renamed over it, so a failure never leaves a partial
// output behind. Everything that can fail other than I/O (path conversion)
// ------------------------------------------------------------- Mach-O model

typedef struct {
    uint64_t vmaddr, vmsize, fileoff, filesize;
} ls_segment;

typedef struct {
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    size_t cmdsEnd;        // 32 + sizeofcmds
    size_t contentStart;   // lowest file offset of content past the load commands
    uint64_t dataEnd;      // end of the last linkedit data range (signature excluded)
    bool hasText;
    uint64_t textFileoff, textFilesize;
    bool hasLinkedit;
    size_t linkeditCmdOff; // offset of the LC_SEGMENT_64 command for __LINKEDIT
    uint64_t leVmaddr, leVmsize, leFileoff, leFilesize;
    bool hasCodeSignature;
    uint32_t sigOff, sigSize; // LC_CODE_SIGNATURE dataoff / datasize
    bool hasInfoPlist;        // __TEXT,__info_plist: an embedded Info.plist
    uint32_t infoPlistOff;    // file offset and size of its first such section,
    uint64_t infoPlistSize;   // the one codesign binds (not range-checked here)
} ls_macho;

// Records a file range referenced by load command `i`: it must lie inside the
// file and past the load commands; the lowest start bounds the header pad.
static BOOL ls_note_range(ls_buf f, ls_macho *m, uint32_t i, uint64_t off, uint64_t size, bool linkedit,
                           NSError **error) {
    if (size == 0) return YES;
    if (off > f.len || size > f.len - off)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load command %u references [%#llx, +%#llx) outside the file (%zu bytes)", i, off, size, f.len);
    if (off < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load command %u references data at %#llx inside the load commands", i, off);
    if (off < m->contentStart) m->contentStart = (size_t)off;
    if (linkedit && off + size > m->dataEnd) m->dataEnd = off + size;
    return YES;
}

static bool ls_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
    return alen && blen && a < b + blen && b < a + alen;
}

// Parses and validates the header, load commands and segment layout. Both
// signing and --verify depend on: every segment inside the file and without
// VM wrap, no overlapping segments, exactly one __TEXT (at file offset 0,
// containing the load commands) and one __LINKEDIT (last in file and VM
// order, ending at EOF), every referenced data range inside the file and past
// the load commands, and at most one LC_CODE_SIGNATURE, covering the end of
// __LINKEDIT.
static BOOL ls_parse_macho(ls_buf f, ls_macho *m, NSError **error) {
    memset(m, 0, sizeof(*m));
    uint32_t magic, cputype;
    if (!ls_r32le(f, 0, &magic) || !ls_r32le(f, 4, &cputype))
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated Mach-O header (%zu bytes)", f.len);
    if (magic != LS_MH_MAGIC_64)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"not a thin 64-bit Mach-O (magic 0x%08x); fat or 32-bit inputs are unsupported", magic);
    if (cputype != LS_CPU_TYPE_ARM64)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"not an arm64 Mach-O (cputype 0x%08x)", cputype);
    if (f.len < 32 || !ls_r32le(f, 12, &m->filetype) || !ls_r32le(f, 16, &m->ncmds) ||
        !ls_r32le(f, 20, &m->sizeofcmds))
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated Mach-O header");
    if (m->filetype != LS_MH_EXECUTE && m->filetype != LS_MH_DYLIB && m->filetype != LS_MH_BUNDLE)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"unsupported Mach-O file type %u (need an executable, dylib or bundle)", m->filetype);
    if (m->ncmds > 4096)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"implausible ncmds %u", m->ncmds);
    uint64_t cmdsEnd64 = 32ull + m->sizeofcmds;
    if (cmdsEnd64 > f.len)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load commands (%u bytes) extend past end of file (%zu)", m->sizeofcmds, f.len);
    m->cmdsEnd = (size_t)cmdsEnd64;
    m->contentStart = f.len;

    NSMutableData *segStore = [NSMutableData dataWithLength:(m->ncmds + 1) * sizeof(ls_segment)];
    ls_segment *segs = segStore.mutableBytes;
    uint32_t nsegs = 0;
    size_t off = 32;
    for (uint32_t i = 0; i < m->ncmds; i++) {
        uint32_t cmd, cmdsize;
        if (m->cmdsEnd - off < 8 || !ls_r32le(f, off, &cmd) || !ls_r32le(f, off + 4, &cmdsize))
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated load command %u", i);
        if (cmdsize < 8 || (cmdsize & 7) != 0 || cmdsize > m->cmdsEnd - off)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed load command %u (cmd 0x%x size %u)", i, cmd, cmdsize);
        switch (cmd) {
        case LS_LC_SEGMENT_64: {
            uint32_t nsects;
            uint64_t vmaddr, vmsize, fileoff, filesize;
            if (cmdsize < 72 || !ls_r64le(f, off + 24, &vmaddr) || !ls_r64le(f, off + 32, &vmsize) ||
                !ls_r64le(f, off + 40, &fileoff) || !ls_r64le(f, off + 48, &filesize) ||
                !ls_r32le(f, off + 64, &nsects))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"short LC_SEGMENT_64 at command %u", i);
            if ((uint64_t)cmdsize != 72ull + 80ull * nsects)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"LC_SEGMENT_64 %u: section array (%u sections) does not match cmdsize %u", i, nsects, cmdsize);
            char segname[17];
            memcpy(segname, f.p + off + 8, 16);
            segname[16] = '\0';
            NSString *shown = ls_escape_bytes((const uint8_t *)segname, strlen(segname), 16);
            if (fileoff > f.len || filesize > f.len - fileoff)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ [%#llx, +%#llx) extends past end of file (%zu bytes)", shown, fileoff, filesize, f.len);
            if (vmsize > UINT64_MAX - vmaddr)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ VM range [%#llx, +%#llx) wraps", shown, vmaddr, vmsize);
            if (filesize > vmsize)
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ filesize %#llx exceeds vmsize %#llx", shown, filesize, vmsize);
            if (fileoff > 0 && filesize > 0) {
                if (fileoff < m->cmdsEnd)
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segment %@ at file offset %#llx overlaps the load commands", shown, fileoff);
                if (fileoff < m->contentStart) m->contentStart = (size_t)fileoff;
            }
            // section_64: sectname[16] segname[16] addr size offset align
            // reloff nreloc flags ...; size at +40, offset at +48, flags at +64.
            for (uint32_t s = 0; s < nsects; s++) {
                size_t soff = off + 72 + 80 * (size_t)s;
                uint64_t sectSize;
                uint32_t sectOff, sflags;
                if (!ls_r64le(f, soff + 40, &sectSize) || !ls_r32le(f, soff + 48, &sectOff) ||
                    !ls_r32le(f, soff + 64, &sflags))
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"truncated section %u of command %u", s, i);
                // codesign binds the first __info_plist section of the __TEXT
                // segment, whatever its type; --verify bounds-checks it.
                if (!m->hasInfoPlist && strcmp(segname, "__TEXT") == 0 &&
                    strncmp((const char *)f.p + soff, "__info_plist", 16) == 0) {
                    m->hasInfoPlist = true;
                    m->infoPlistOff = sectOff;
                    m->infoPlistSize = sectSize;
                }
                uint32_t type = sflags & 0xff;
                if (sectSize == 0 || type == LS_S_ZEROFILL || type == LS_S_GB_ZEROFILL ||
                    type == LS_S_THREAD_LOCAL_ZEROFILL)
                    continue; // no file content
                if (sectOff < m->cmdsEnd)
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"section %u of segment %@ at file offset %#x overlaps the load commands", s, shown, sectOff);
                if (sectOff < fileoff || sectOff - fileoff > filesize || sectSize > filesize - (sectOff - fileoff))
                    return ls_fail(error, LSContainerSignerErrorMalformedInput, @"section %u of segment %@ [%#x, +%#llx) lies outside the segment's file range",
                             s, shown, sectOff, sectSize);
                if (sectOff < m->contentStart) m->contentStart = sectOff;
            }
            if (strcmp(segname, "__TEXT") == 0) {
                if (m->hasText) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"more than one __TEXT segment");
                m->hasText = true;
                m->textFileoff = fileoff;
                m->textFilesize = filesize;
            }
            if (strcmp(segname, "__LINKEDIT") == 0) {
                if (m->hasLinkedit) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"more than one __LINKEDIT segment");
                m->hasLinkedit = true;
                m->linkeditCmdOff = off;
                m->leVmaddr = vmaddr;
                m->leVmsize = vmsize;
                m->leFileoff = fileoff;
                m->leFilesize = filesize;
            } else {
                segs[nsegs++] = (ls_segment){ vmaddr, vmsize, fileoff, filesize };
            }
            break;
        }
        case LS_LC_CODE_SIGNATURE:
            if (m->hasCodeSignature) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"more than one LC_CODE_SIGNATURE");
            if (cmdsize != 16) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"LC_CODE_SIGNATURE (command %u) has size %u, expected 16", i, cmdsize);
            m->hasCodeSignature = true;
            ls_r32le(f, off + 8, &m->sigOff);
            ls_r32le(f, off + 12, &m->sigSize);
            if (m->sigSize == 0) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"empty LC_CODE_SIGNATURE");
            if (!ls_note_range(f, m, i, m->sigOff, m->sigSize, false, error)) return NO;
            break;
        case LS_LC_SEGMENT_SPLIT_INFO:
        case LS_LC_FUNCTION_STARTS:
        case LS_LC_DATA_IN_CODE:
        case LS_LC_DYLIB_CODE_SIGN_DRS:
        case LS_LC_LINKER_OPTIMIZATION_HINT:
        case LS_LC_DYLD_EXPORTS_TRIE:
        case LS_LC_DYLD_CHAINED_FIXUPS:
        case LS_LC_ATOM_INFO:
        case LS_LC_FUNCTION_VARIANTS:
        case LS_LC_FUNCTION_VARIANT_FIXUPS:
        case LS_LC_LAZY_LOAD_DYLIB_INFO: {
            uint32_t dataoff, datasize;
            if (cmdsize != 16 || !ls_r32le(f, off + 8, &dataoff) || !ls_r32le(f, off + 12, &datasize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed linkedit_data_command %u (cmd 0x%x size %u)", i, cmd, cmdsize);
            if (!ls_note_range(f, m, i, dataoff, datasize, true, error)) return NO;
            break;
        }
        case LS_LC_SYMTAB: {
            uint32_t symoff, nsyms, stroff, strsize;
            if (cmdsize != 24 || !ls_r32le(f, off + 8, &symoff) || !ls_r32le(f, off + 12, &nsyms) ||
                !ls_r32le(f, off + 16, &stroff) || !ls_r32le(f, off + 20, &strsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_SYMTAB (command %u)", i);
            if (!ls_note_range(f, m, i, symoff, (uint64_t)nsyms * 16, true, error)) return NO;
            if (!ls_note_range(f, m, i, stroff, strsize, true, error)) return NO;
            break;
        }
        case LS_LC_DYSYMTAB: {
            // tocoff/ntoc, modtaboff/nmodtab, extrefsymoff/nextrefsyms,
            // indirectsymoff/nindirectsyms, extreloff/nextrel, locreloff/nlocrel
            static const uint32_t entrySize[6] = { 8, 56, 4, 4, 8, 8 };
            if (cmdsize != 80) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_DYSYMTAB (command %u)", i);
            for (unsigned k = 0; k < 6; k++) {
                uint32_t tOff, tCount;
                ls_r32le(f, off + 32 + 8 * k, &tOff);
                ls_r32le(f, off + 36 + 8 * k, &tCount);
                if (!ls_note_range(f, m, i, tOff, (uint64_t)tCount * entrySize[k], true, error)) return NO;
            }
            break;
        }
        case LS_LC_DYLD_INFO:
        case LS_LC_DYLD_INFO_ONLY:
            // rebase, bind, weak_bind, lazy_bind, export: (off, size) pairs
            if (cmdsize != 48) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_DYLD_INFO (command %u)", i);
            for (unsigned k = 0; k < 5; k++) {
                uint32_t tOff, tSize;
                ls_r32le(f, off + 8 + 8 * k, &tOff);
                ls_r32le(f, off + 12 + 8 * k, &tSize);
                if (!ls_note_range(f, m, i, tOff, tSize, true, error)) return NO;
            }
            break;
        case LS_LC_ENCRYPTION_INFO_64: {
            uint32_t cryptoff, cryptsize;
            if (cmdsize != 24 || !ls_r32le(f, off + 8, &cryptoff) || !ls_r32le(f, off + 12, &cryptsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_ENCRYPTION_INFO_64 (command %u)", i);
            if (!ls_note_range(f, m, i, cryptoff, cryptsize, false, error)) return NO;
            break;
        }
        case LS_LC_NOTE: {
            uint64_t noteOff, noteSize;
            if (cmdsize != 40 || !ls_r64le(f, off + 24, &noteOff) || !ls_r64le(f, off + 32, &noteSize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"malformed LC_NOTE (command %u)", i);
            if (!ls_note_range(f, m, i, noteOff, noteSize, false, error)) return NO;
            break;
        }
        default:
            break;
        }
        off += cmdsize;
    }
    if (off != m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"load commands do not end on sizeofcmds boundary");
    if (m->hasCodeSignature)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"input already has LC_CODE_SIGNATURE; refusing to re-sign");
    if (!m->hasText) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"no __TEXT segment found");
    if (!m->hasLinkedit) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"no __LINKEDIT segment found");
    // dyld maps the header and load commands through __TEXT. Once __TEXT
    // covers [0, cmdsEnd), the pairwise check below also rejects any other
    // segment mapping the header.
    if (m->textFileoff != 0 || m->textFilesize < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__TEXT [%#llx, +%#llx) must start at file offset 0 and contain the load commands (%#zx bytes)",
                 m->textFileoff, m->textFilesize, m->cmdsEnd);
    if (m->leFileoff < m->cmdsEnd)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT at file offset %#llx overlaps the load commands", m->leFileoff);
    for (uint32_t a = 0; a < nsegs; a++) {
        if (segs[a].filesize && segs[a].fileoff + segs[a].filesize > m->leFileoff)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT is not the last segment in the file (a segment ends at %#llx, __LINKEDIT starts at %#llx)",
                     segs[a].fileoff + segs[a].filesize, m->leFileoff);
        if (segs[a].vmsize && segs[a].vmaddr + segs[a].vmsize > m->leVmaddr)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT is not the last segment in memory (a segment ends at %#llx, __LINKEDIT starts at %#llx)",
                     segs[a].vmaddr + segs[a].vmsize, m->leVmaddr);
        for (uint32_t b = a + 1; b < nsegs; b++) {
            if (ls_overlap(segs[a].fileoff, segs[a].filesize, segs[b].fileoff, segs[b].filesize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segments overlap in the file at %#llx and %#llx", segs[a].fileoff, segs[b].fileoff);
            if (ls_overlap(segs[a].vmaddr, segs[a].vmsize, segs[b].vmaddr, segs[b].vmsize))
                return ls_fail(error, LSContainerSignerErrorMalformedInput, @"segments overlap in memory at %#llx and %#llx", segs[a].vmaddr, segs[b].vmaddr);
        }
    }
    // The signature is appended after the file, inside a grown __LINKEDIT;
    // trailing bytes outside every segment are not supported.
    if (m->leFileoff + m->leFilesize != f.len)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT [%#llx, +%#llx) does not end at the end of the file (%zu bytes)",
                 m->leFileoff, m->leFilesize, f.len);
    if (m->hasCodeSignature) {
        if (m->sigOff < m->leFileoff || (uint64_t)m->sigOff + m->sigSize != f.len)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"code signature [%#x, +%#x) is not at the end of __LINKEDIT and the file", m->sigOff, m->sigSize);
        if (m->dataEnd > m->sigOff)
            return ls_fail(error, LSContainerSignerErrorMalformedInput, @"linkedit data extends into the code signature");
    }
    return YES;
}

// ------------------------------------------------------------ DER utilities
// Low-tag-number-form DER reader; all tags we handle are < 31. Lengths must
// be definite and minimally encoded. Advances *pp past the TLV; returns tag,
// content slice, and raw TLV extent.
static bool ls_der_tlv(const uint8_t **pp, const uint8_t *end,
                        uint8_t *tag, const uint8_t **content, size_t *contentLen,
                        const uint8_t **tlv, size_t *tlvLen) {
    const uint8_t *p = *pp;
    if (p >= end) return false;
    const uint8_t *start = p;
    if ((*p & 0x1f) == 0x1f) return false; // multi-byte tags not used here
    *tag = *p++;
    if (p >= end) return false;
    uint8_t lb = *p++;
    size_t len;
    if ((lb & 0x80) == 0) {
        len = lb;
    } else {
        unsigned n = lb & 0x7f;
        // no indefinite form (0x80), at most 4 length bytes, no leading zero
        if (n == 0 || n > 4 || (size_t)(end - p) < n || *p == 0) return false;
        len = 0;
        for (unsigned i = 0; i < n; i++) len = (len << 8) | *p++;
        if (len < 0x80) return false; // DER requires the short form
    }
    if ((size_t)(end - p) < len) return false;
    *content = p;
    *contentLen = len;
    *tlv = start;
    *tlvLen = (size_t)(p - start) + len;
    *pp = p + len;
    return true;
}



static bool ls_der_next(ls_buf *in, uint8_t want, ls_buf *content, ls_buf *whole) {
    const uint8_t *p = in->p, *c, *tlv;
    uint8_t tag;
    size_t clen, tlvLen;
    if (!ls_der_tlv(&p, in->p + in->len, &tag, &c, &clen, &tlv, &tlvLen) || tag != want) return false;
    *content = (ls_buf){ c, clen };
    if (whole) *whole = (ls_buf){ tlv, tlvLen };
    in->len -= (size_t)(p - in->p);
    in->p = p;
    return true;
}

static bool ls_oid_is(ls_buf c, const uint8_t *oid, size_t n) {
    return c.len == n && memcmp(c.p, oid, n) == 0;
}

// AlgorithmIdentifier content: an OID and absent or NULL parameters (RFC 5754
// allows both for SHA-2 digests; RSA signatures use NULL, ECDSA none).
static bool ls_alg_id(ls_buf alg, ls_buf *oid) {
    ls_buf null;
    if (!ls_der_next(&alg, 0x06, oid, NULL)) return false;
    if (alg.len && (!ls_der_next(&alg, 0x05, &null, NULL) || null.len)) return false;
    return alg.len == 0;
}

static void ls_der_len(NSMutableData *d, size_t len) {
    if (len < 0x80) {
        uint8_t b = (uint8_t)len;
        [d appendBytes:&b length:1];
    } else {
        uint8_t tmp[8];
        unsigned n = 0;
        size_t v = len;
        while (v) { tmp[7 - n] = (uint8_t)v; v >>= 8; n++; }
        uint8_t hdr = 0x80 | (uint8_t)n;
        [d appendBytes:&hdr length:1];
        [d appendBytes:tmp + (8 - n) length:n];
    }
}

static void ls_der_tag(NSMutableData *d, uint8_t tag, NSData *content) {
    [d appendBytes:&tag length:1];
    ls_der_len(d, content.length);
    [d appendData:content];
}

static NSData *ls_der(uint8_t tag, NSData *content) {
    NSMutableData *d = [NSMutableData data];
    ls_der_tag(d, tag, content);
    return d;
}

static NSData *ls_der_oid(const uint8_t *bytes, size_t n) {
    return ls_der(0x06, [NSData dataWithBytes:bytes length:n]);
}


static NSData *ls_alg_seq(const uint8_t *oid, size_t oidLen, BOOL withNull) {
    NSMutableData *c = [NSMutableData data];
    [c appendData:ls_der_oid(oid, oidLen)];
    if (withNull) [c appendBytes:"\x05\x00" length:2];
    return ls_der(0x30, c);
}

// UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ (the DER forms).
static NSDate *ls_der_time(uint8_t tag, const uint8_t *p, size_t len) {
    size_t ylen = tag == 0x17 ? 2 : tag == 0x18 ? 4 : 0;
    if (ylen == 0 || len != ylen + 11 || p[len - 1] != 'Z') return nil;
    for (size_t i = 0; i + 1 < len; i++)
        if (p[i] < '0' || p[i] > '9') return nil;
    int year = 0;
    for (size_t i = 0; i < ylen; i++) year = year * 10 + (p[i] - '0');
    if (ylen == 2) year += year < 50 ? 2000 : 1900;
    const uint8_t *q = p + ylen;
    int f[5];
    for (unsigned i = 0; i < 5; i++) f[i] = (q[2 * i] - '0') * 10 + (q[2 * i + 1] - '0');
    if (f[0] < 1 || f[0] > 12 || f[1] < 1 || f[1] > 31 || f[2] > 23 || f[3] > 59 || f[4] > 59) return nil;
    struct tm tm = { .tm_year = year - 1900, .tm_mon = f[0] - 1, .tm_mday = f[1],
                     .tm_hour = f[2], .tm_min = f[3], .tm_sec = f[4] };
    return [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)timegm(&tm)];
}


// ----------------------------------------------------- certificate decoding

typedef struct {
    NSData *tbsTLV;     // raw TBSCertificate, what the issuer signed
    NSData *serialTLV;  // raw INTEGER TLV
    NSData *issuerTLV;  // raw Name TLV of the issuer
    NSData *subjectTLV; // raw Name TLV of the subject
    NSString *subjectCN;
    NSString *subjectOU;
    NSDate *notBefore, *notAfter;
    NSData *sigAlgOID;  // outer signatureAlgorithm OID content
    NSData *signature;  // signatureValue without the unused-bits byte
    bool selfSigned;    // subject == issuer
    bool codeSigning;   // extendedKeyUsage lists id-kp-codeSigning
} ls_cert_info;

static NSString *ls_der_string(uint8_t tag, const uint8_t *p, size_t len) {
    if (tag == 0x1e) // BMPString, UTF-16BE
        return [[NSString alloc] initWithBytes:p length:len encoding:NSUTF16BigEndianStringEncoding];
    // UTF8String, PrintableString, TeletexString (ASCII subset), IA5String
    return [[NSString alloc] initWithBytes:p length:len encoding:NSUTF8StringEncoding];
}

// Parse an X.501 Name (SET OF RDN) content and return attr for OID {55,04,x}.
static NSString *ls_name_attr(const uint8_t *p, size_t len, uint8_t oidLastByte) {
    const uint8_t *end = p + len;
    while (p < end) {
        uint8_t tag;
        const uint8_t *c, *tlv;
        size_t clen, tlvlen;
        if (!ls_der_tlv(&p, end, &tag, &c, &clen, &tlv, &tlvlen) || tag != 0x31) return nil;
        const uint8_t *rp = c, *rend = c + clen;
        while (rp < rend) {
            const uint8_t *rc, *rtlv;
            size_t rclen, rtlvlen;
            uint8_t rtag;
            if (!ls_der_tlv(&rp, rend, &rtag, &rc, &rclen, &rtlv, &rtlvlen) || rtag != 0x30) return nil;
            const uint8_t *ap = rc, *aend = rc + rclen;
            const uint8_t *oc, *otlv, *vc, *vtlv;
            size_t oclen, otlvlen, vclen, vtlvlen;
            uint8_t otag, vtag;
            if (!ls_der_tlv(&ap, aend, &otag, &oc, &oclen, &otlv, &otlvlen) || otag != 0x06) return nil;
            if (!ls_der_tlv(&ap, aend, &vtag, &vc, &vclen, &vtlv, &vtlvlen)) return nil;
            if (oclen == 3 && oc[0] == 0x55 && oc[1] == 0x04 && oc[2] == oidLastByte)
                return ls_der_string(vtag, vc, vclen);
        }
    }
    return nil;
}

// [3] Extensions: sets info->codeSigning when extendedKeyUsage lists
// id-kp-codeSigning (codesign -v enforces that EKU).
static bool ls_parse_extensions(ls_buf ext, ls_cert_info *info) {
    static const uint8_t kOidExtKeyUsage[] = { 0x55, 0x1d, 0x25 };
    static const uint8_t kOidCodeSigningKP[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    ls_buf seq, x, oid, val, kps, kp;
    if (!ls_der_next(&ext, 0x30, &seq, NULL) || ext.len) return false;
    while (seq.len) {
        if (!ls_der_next(&seq, 0x30, &x, NULL) || !ls_der_next(&x, 0x06, &oid, NULL)) return false;
        ls_buf critical;
        if (x.len && x.p[0] == 0x01 && !ls_der_next(&x, 0x01, &critical, NULL)) return false;
        if (!ls_der_next(&x, 0x04, &val, NULL) || x.len) return false;
        if (!ls_oid_is(oid, kOidExtKeyUsage, sizeof(kOidExtKeyUsage))) continue;
        if (!ls_der_next(&val, 0x30, &kps, NULL) || val.len) return false;
        while (kps.len) {
            if (!ls_der_next(&kps, 0x06, &kp, NULL)) return false;
            if (ls_oid_is(kp, kOidCodeSigningKP, sizeof(kOidCodeSigningKP))) info->codeSigning = true;
        }
    }
    return true;
}

static bool ls_parse_certificate(NSData *der, ls_cert_info *info) {
    *info = (ls_cert_info){0};
    ls_buf in = ls_buf_from_data(der), cert, tbs, tbsTLV, x, xTLV, vp;
    if (!ls_der_next(&in, 0x30, &cert, NULL) || in.len) return false;
    // TBSCertificate, kept raw: it is what the issuer signed
    if (!ls_der_next(&cert, 0x30, &tbs, &tbsTLV)) return false;
    info->tbsTLV = [NSData dataWithBytes:tbsTLV.p length:tbsTLV.len];
    if (tbs.len && tbs.p[0] == 0xa0 && !ls_der_next(&tbs, 0xa0, &x, NULL)) return false; // [0] version
    // serialNumber INTEGER — keep the raw TLV
    if (!ls_der_next(&tbs, 0x02, &x, &xTLV)) return false;
    info->serialTLV = [NSData dataWithBytes:xTLV.p length:xTLV.len];
    // signature AlgorithmIdentifier
    if (!ls_der_next(&tbs, 0x30, &x, NULL)) return false;
    // issuer Name — keep the raw TLV
    if (!ls_der_next(&tbs, 0x30, &x, &xTLV)) return false;
    info->issuerTLV = [NSData dataWithBytes:xTLV.p length:xTLV.len];
    // validity
    if (!ls_der_next(&tbs, 0x30, &vp, NULL)) return false;
    for (unsigned i = 0; i < 2; i++) {
        const uint8_t *p = vp.p, *c, *tlv;
        uint8_t tag;
        size_t clen, tlvLen;
        if (!ls_der_tlv(&p, vp.p + vp.len, &tag, &c, &clen, &tlv, &tlvLen)) return false;
        NSDate *t = ls_der_time(tag, c, clen);
        if (!t) return false;
        if (i == 0) info->notBefore = t; else info->notAfter = t;
        vp.len -= (size_t)(p - vp.p);
        vp.p = p;
    }
    if (vp.len) return false;
    // subject Name
    if (!ls_der_next(&tbs, 0x30, &x, &xTLV)) return false;
    info->subjectTLV = [NSData dataWithBytes:xTLV.p length:xTLV.len];
    info->subjectCN = ls_name_attr(x.p, x.len, 0x03);
    info->subjectOU = ls_name_attr(x.p, x.len, 0x0b);
    info->selfSigned = [info->subjectTLV isEqual:info->issuerTLV];
    // subjectPublicKeyInfo, then optional [1]/[2] unique IDs and [3] extensions
    if (!ls_der_next(&tbs, 0x30, &x, NULL)) return false;
    if (tbs.len && tbs.p[0] == 0x81 && !ls_der_next(&tbs, 0x81, &x, NULL)) return false;
    if (tbs.len && tbs.p[0] == 0x82 && !ls_der_next(&tbs, 0x82, &x, NULL)) return false;
    if (tbs.len && (!ls_der_next(&tbs, 0xa3, &x, NULL) || !ls_parse_extensions(x, info))) return false;
    if (tbs.len) return false;
    // signatureAlgorithm and signatureValue
    ls_buf alg, oid;
    if (!ls_der_next(&cert, 0x30, &alg, NULL) || !ls_der_next(&alg, 0x06, &oid, NULL)) return false;
    info->sigAlgOID = [NSData dataWithBytes:oid.p length:oid.len];
    if (!ls_der_next(&cert, 0x03, &x, NULL) || x.len < 1 || x.p[0] != 0 || cert.len) return false;
    info->signature = [NSData dataWithBytes:x.p + 1 length:x.len - 1];
    return info->subjectCN != nil;
}

static bool ls_cert_valid_at(const ls_cert_info *ci, NSDate *now) {
    return [now compare:ci->notBefore] != NSOrderedAscending && [now compare:ci->notAfter] != NSOrderedDescending;
}

// SecKeyAlgorithm for an X.509 signatureAlgorithm OID (PKCS#1 v1.5 RSA with
// SHA-1/256/384/512, ECDSA with SHA-256/384/512), or NULL.
static SecKeyAlgorithm ls_x509_sig_alg(NSData *oid) {
    static const uint8_t kPkcs1[8] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01 };
    static const uint8_t kEcdsaSha2[7] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03 };
    const uint8_t *p = oid.bytes;
    if (oid.length == 9 && memcmp(p, kPkcs1, 8) == 0) {
        switch (p[8]) {
        case 0x05: return kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1;
        case 0x0b: return kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256;
        case 0x0c: return kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384;
        case 0x0d: return kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA512;
        }
    } else if (oid.length == 8 && memcmp(p, kEcdsaSha2, 7) == 0) {
        switch (p[7]) {
        case 0x02: return kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
        case 0x03: return kSecKeyAlgorithmECDSASignatureMessageX962SHA384;
        case 0x04: return kSecKeyAlgorithmECDSASignatureMessageX962SHA512;
        }
    }
    return NULL;
}

// Whether the certificate `issuerDER`'s public key verifies child's signature.
static bool ls_cert_issued_by(const ls_cert_info *child, NSData *issuerDER) {
    SecKeyAlgorithm alg = ls_x509_sig_alg(child->sigAlgOID);
    SecCertificateRef cert = alg ? SecCertificateCreateWithData(NULL, (__bridge CFDataRef)issuerDER) : NULL;
    SecKeyRef key = cert ? SecCertificateCopyKey(cert) : NULL;
    if (cert) CFRelease(cert);
    if (!key) return false;
    bool ok = SecKeyVerifySignature(key, alg, (__bridge CFDataRef)child->tbsTLV,
                                    (__bridge CFDataRef)child->signature, NULL);
    CFRelease(key);
    return ok;
}

// First candidate that issued `child`: its subject equals child's issuer, it
// is valid at `now`, self-signed exactly when a root is wanted, and its key
// verifies child's signature (several WWDR generations share a subject).
static NSData *ls_find_issuer(const ls_cert_info *child, NSArray<NSData *> *candidates, NSDate *now, bool root) {
    for (NSData *der in candidates) {
        ls_cert_info ci;
        if (!ls_parse_certificate(der, &ci) || ci.selfSigned != root || ![ci.subjectTLV isEqual:child->issuerTLV] ||
            !ls_cert_valid_at(&ci, now))
            continue;
        if (ls_cert_issued_by(child, der)) return der;
    }
    return nil;
}

// Certificates to embed, ordered like Apple's CMS: the intermediate that
// issued the leaf (WWDR), then its root when one is among the candidates
// (Apple embeds the Apple Root CA as well), leaf last. Returns nil with
// *error when no issuing intermediate is found.
static NSArray<NSData *> *ls_select_chain(NSData *leafDER, NSArray<NSData *> *candidates, NSDate *now,
                                           NSString **error) {
    ls_cert_info leaf, inter;
    if (!ls_parse_certificate(leafDER, &leaf)) {
        *error = @"cannot parse the leaf certificate";
        return nil;
    }
    NSData *interDER = ls_find_issuer(&leaf, candidates, now, false);
    if (!interDER || !ls_parse_certificate(interDER, &inter)) {
        *error = [NSString stringWithFormat:@"could not locate the intermediate CA certificate (WWDR) that issued '%@'",
                  ls_escape(leaf.subjectCN, LS_MAX_SHOWN)];
        return nil;
    }
    NSMutableArray<NSData *> *certs = [NSMutableArray arrayWithObject:interDER];
    NSData *rootDER = ls_find_issuer(&inter, candidates, now, true);
    if (rootDER) [certs addObject:rootDER];
    [certs addObject:leafDER];
    return certs;
}

// ------------------------------------------------------- blob construction

static void ls_pad4(NSMutableData *d) {
    uint8_t z[3] = {0, 0, 0};
    NSUInteger pad = (4 - d.length % 4) % 4;
    if (pad) [d appendBytes:z length:pad];
}

// Designated requirement, expression form, mirroring Apple's layout:
//   identifier IDENT and anchor apple generic and
//   certificate leaf[subject.CN] = CN and
//   certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */
static NSData *ls_build_requirements(NSString *ident, NSString *leafCN) {
    static const uint8_t kOidAppleCertExt[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01 };
    NSData *identData = [ident dataUsingEncoding:NSUTF8StringEncoding];
    NSData *cnData = [leafCN dataUsingEncoding:NSUTF8StringEncoding];

    NSMutableData *expr = [NSMutableData data];
    ls_be32(expr, 1); // kind: expression form
    ls_be32(expr, 6); // opAnd
    ls_be32(expr, 2); // opIdent
    ls_be32(expr, (uint32_t)identData.length);
    [expr appendData:identData];
    ls_pad4(expr);
    ls_be32(expr, 6);  // opAnd
    ls_be32(expr, 15); // opAppleGenericAnchor
    ls_be32(expr, 6);  // opAnd
    ls_be32(expr, 11); // opCertField
    ls_be32(expr, 0);  // leaf
    ls_be32(expr, 10); // strlen("subject.CN")
    [expr appendBytes:"subject.CN" length:10];
    ls_pad4(expr);
    ls_be32(expr, 1); // matchEqual
    ls_be32(expr, (uint32_t)cnData.length);
    [expr appendData:cnData];
    ls_pad4(expr);
    ls_be32(expr, 14); // opCertGeneric
    ls_be32(expr, 1);  // certificate slot 1 (intermediate)
    ls_be32(expr, (uint32_t)sizeof(kOidAppleCertExt));
    [expr appendBytes:kOidAppleCertExt length:sizeof(kOidAppleCertExt)];
    ls_pad4(expr);
    ls_be32(expr, 0); // matchExists

    NSMutableData *req = [NSMutableData data];
    ls_be32(req, LS_MAGIC_REQUIREMENT);
    ls_be32(req, (uint32_t)expr.length + 8);
    [req appendData:expr];

    NSMutableData *set = [NSMutableData data];
    ls_be32(set, LS_MAGIC_REQUIREMENTS);
    ls_be32(set, (uint32_t)req.length + 20);
    ls_be32(set, 1);  // count
    ls_be32(set, 3);  // designated requirement
    ls_be32(set, 20); // offset of first requirement
    [set appendData:req];
    return set;
}


static void ls_pad_ident(NSMutableData *d, NSString *s) {
    NSData *b = [s dataUsingEncoding:NSUTF8StringEncoding];
    [d appendData:b];
    uint8_t z = 0;
    [d appendBytes:&z length:1];
}

static NSUInteger ls_cd_length(NSString *ident, NSString *team, NSUInteger nCodeSlots) {
    return 0x58 + [ident dataUsingEncoding:NSUTF8StringEncoding].length + 1 +
           (team ? [team dataUsingEncoding:NSUTF8StringEncoding].length + 1 : 0) +
           (2 + nCodeSlots) * LS_HASH_SIZE;
}

// CodeDirectory v=0x20400. Special slots: requirements (-2), zero Info.plist
// slot (-1), then nCodeSlots page hashes. No team string when `team` is nil.
static NSData *ls_build_code_directory(NSString *ident, NSString *team, uint32_t flags, uint32_t codeLimit,
                                        uint64_t execSegBase, uint64_t execSegLimit, uint64_t execSegFlags,
                                        NSData *reqHash, NSArray<NSData *> *pageHashes) {
    NSUInteger identLen = [ident dataUsingEncoding:NSUTF8StringEncoding].length + 1;
    NSUInteger teamLen = team ? [team dataUsingEncoding:NSUTF8StringEncoding].length + 1 : 0;
    uint32_t identOff = 0x58;
    uint32_t teamOff = team ? identOff + (uint32_t)identLen : 0;
    uint32_t hashOff = identOff + (uint32_t)identLen + (uint32_t)teamLen + 2 * LS_HASH_SIZE;
    uint32_t length = hashOff + (uint32_t)pageHashes.count * LS_HASH_SIZE;

    NSMutableData *cd = [NSMutableData data];
    ls_be32(cd, LS_MAGIC_CODEDIRECTORY);
    ls_be32(cd, length);
    ls_be32(cd, LS_CD_VERSION);
    ls_be32(cd, flags);
    ls_be32(cd, hashOff);
    ls_be32(cd, identOff);
    ls_be32(cd, 2); // nSpecialSlots
    ls_be32(cd, (uint32_t)pageHashes.count);
    ls_be32(cd, codeLimit);
    uint8_t hd[4] = { LS_HASH_SIZE, 2, 0, LS_PAGE_BITS }; // sha256, platform 0
    [cd appendBytes:hd length:4];
    ls_be32(cd, 0); // spare2
    ls_be32(cd, 0); // scatterOffset
    ls_be32(cd, teamOff);
    ls_be32(cd, 0); // spare3
    ls_be64(cd, 0); // codeLimit64
    ls_be64(cd, execSegBase);
    ls_be64(cd, execSegLimit);
    ls_be64(cd, execSegFlags);
    ls_pad_ident(cd, ident);
    if (team) ls_pad_ident(cd, team);
    [cd appendData:reqHash];                       // special slot -2
    uint8_t zeros[LS_HASH_SIZE] = {0};
    [cd appendBytes:zeros length:LS_HASH_SIZE];   // special slot -1 (no Info.plist)
    for (NSData *h in pageHashes) [cd appendData:h];
    return cd;
}

// --------------------------------------------------------------- CMS (BER)

static const uint8_t kOidSignedData[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
static const uint8_t kOidData[]       = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 };
static const uint8_t kOidSHA256[]     = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint8_t kOidSHA256RSA[]  = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
static const uint8_t kOidSHA256ECDSA[]= { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
static const uint8_t kOidContentType[]= { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03 };
static const uint8_t kOidSigningTime[]= { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05 };
static const uint8_t kOidMessageDigest[]={0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
static const uint8_t kOidAppleHashAgilityV1[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x01 };
static const uint8_t kOidAppleHashAgilityV2[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02 };

static NSData *ls_digest_alg_seq(void) {
    return ls_alg_seq(kOidSHA256, sizeof(kOidSHA256), YES);
}

static NSData *ls_attr(const uint8_t *oid, size_t oidLen, NSData *valueTlv) {
    NSMutableData *c = [NSMutableData data];
    [c appendData:ls_der_oid(oid, oidLen)];
    [c appendData:ls_der(0x31, valueTlv)];
    return ls_der(0x30, c);
}

// The cdhashes plist Apple embeds as the 1.2.840.113635.100.9.1 attribute.
static NSData *ls_cdhash_plist(NSData *cdHash20) {
    NSString *b64 = [cdHash20 base64EncodedStringWithOptions:0];
    NSString *plist = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        @"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        @"<plist version=\"1.0\">\n"
        @"<dict>\n"
        @"\t<key>cdhashes</key>\n"
        @"\t<array>\n"
        @"\t\t<data>\n"
        @"\t\t%@\n"
        @"\t\t</data>\n"
        @"\t</array>\n"
        @"</dict>\n"
        @"</plist>\n", b64];
    return [plist dataUsingEncoding:NSUTF8StringEncoding];
}

// Signed attributes in Apple's exact order (contentType, signingTime,
// messageDigest, hash-agility-v2, hash-agility-v1 plist). Returned as the
// attribute content bytes; caller wraps with 0x31 (for signing) or 0xa0.
static NSData *ls_signed_attrs_content(NSData *cdHash32, NSString *signingTime) {
    NSMutableData *c = [NSMutableData data];
    [c appendData:ls_attr(kOidContentType, sizeof(kOidContentType),
                           ls_der_oid(kOidData, sizeof(kOidData)))];
    [c appendData:ls_attr(kOidSigningTime, sizeof(kOidSigningTime),
                           ls_der(0x17, [signingTime dataUsingEncoding:NSASCIIStringEncoding]))];
    [c appendData:ls_attr(kOidMessageDigest, sizeof(kOidMessageDigest),
                           ls_der(0x04, cdHash32))];
    NSMutableData *agility = [NSMutableData data];
    [agility appendData:ls_der_oid(kOidSHA256, sizeof(kOidSHA256))];
    [agility appendData:ls_der(0x04, cdHash32)];
    [c appendData:ls_attr(kOidAppleHashAgilityV2, sizeof(kOidAppleHashAgilityV2),
                           ls_der(0x30, agility))];
    [c appendData:ls_attr(kOidAppleHashAgilityV1, sizeof(kOidAppleHashAgilityV1),
                           ls_der(0x04, ls_cdhash_plist([cdHash32 subdataWithRange:NSMakeRange(0, 20)])))];
    return c;
}

// Assemble the full CMS ContentInfo. Outer layers use BER indefinite lengths
// exactly like Apple's signer; inner layers are definite-length DER.
static NSData *ls_build_cms(NSArray<NSData *> *certDERs, NSData *issuerTLV, NSData *serialTLV,
                             NSData *attrsContent, NSData *signature, BOOL rsaKey) {
    // SignerInfo
    NSMutableData *sid = [NSMutableData data];
    [sid appendData:issuerTLV];
    [sid appendData:serialTLV];
    NSMutableData *si = [NSMutableData data];
    uint8_t version[3] = { 0x02, 0x01, 0x01 };
    [si appendBytes:version length:3];
    [si appendData:ls_der(0x30, sid)]; // issuerAndSerialNumber
    [si appendData:ls_digest_alg_seq()];
    [si appendData:ls_der(0xa0, attrsContent)]; // [0] signed attributes
    [si appendData:rsaKey ? ls_alg_seq(kOidSHA256RSA, sizeof(kOidSHA256RSA), YES)
                          : ls_alg_seq(kOidSHA256ECDSA, sizeof(kOidSHA256ECDSA), NO)];
    [si appendData:ls_der(0x04, signature)];
    NSData *signerInfo = ls_der(0x30, si);

    NSMutableData *certs = [NSMutableData data];
    for (NSData *c in certDERs) [certs appendData:c];

    NSMutableData *cms = [NSMutableData data];
    uint8_t hdr[2];
    hdr[0] = 0x30; hdr[1] = 0x80; [cms appendBytes:hdr length:2]; // ContentInfo, indefinite
    [cms appendData:ls_der_oid(kOidSignedData, sizeof(kOidSignedData))];
    hdr[0] = 0xa0; [cms appendBytes:hdr length:2]; // [0], indefinite
    hdr[0] = 0x30; [cms appendBytes:hdr length:2]; // SignedData, indefinite
    [cms appendBytes:version length:3];
    [cms appendData:ls_der(0x31, ls_digest_alg_seq())]; // digestAlgorithms
    hdr[0] = 0x30; [cms appendBytes:hdr length:2]; // contentInfo, indefinite
    [cms appendData:ls_der_oid(kOidData, sizeof(kOidData))]; // detached content
    uint8_t eoc[2] = { 0, 0 };
    [cms appendBytes:eoc length:2]; // EOC contentInfo
    [cms appendData:ls_der(0xa0, certs)];        // [0] certificates
    [cms appendData:ls_der(0x31, signerInfo)];   // signerInfos
    [cms appendBytes:eoc length:2]; // EOC SignedData
    [cms appendBytes:eoc length:2]; // EOC [0]
    [cms appendBytes:eoc length:2]; // EOC ContentInfo
    return cms;
}

// ------------------------------------------------------------------ signer

// A signer: private key plus everything the CMS and requirements need.
typedef struct {
    SecKeyRef key;            // borrowed from the caller
    BOOL rsa;
    size_t sigLen;            // reserved signature length (upper bound)
    NSArray<NSData *> *certs; // intermediates first, leaf last
    NSString *cn;             // leaf subject CN (goes into the requirement)
    NSString *team;           // leaf subject OU (team identifier)
    NSData *issuerTLV;        // raw issuer Name TLV of the leaf
    NSData *serialTLV;        // raw serial INTEGER TLV of the leaf
} ls_signer;

// Largest signature a key produces: RSA PKCS#1 v1.5 signatures are exactly the
// modulus size (`size` = block size in bytes); an X9.62 ECDSA signature is a
// DER SEQUENCE of two INTEGERs of at most ceil(bits/8)+1 bytes each (`size` =
// key bits): 72 bytes for P-256, 104 for P-384, 141 for P-521.
static size_t ls_signature_bound(BOOL rsa, size_t size) {
    if (rsa || size == 0) return size;
    size_t n = (size + 7) / 8 + 1, content = 2 * (2 + n);
    return content + (content < 128 ? 2 : 3);
}

static BOOL ls_signer_key_setup(ls_signer *s, NSError **error) {
    NSDictionary *keyAttrs = CFBridgingRelease(SecKeyCopyAttributes(s->key));
    id type = keyAttrs[(__bridge id)kSecAttrKeyType];
    s->rsa = [type isEqual:(__bridge id)kSecAttrKeyTypeRSA];
    if (!s->rsa && ![type isEqual:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom])
        return ls_fail(error, LSContainerSignerErrorIdentity, @"unsupported signing key type %@", type);
    SecKeyAlgorithm alg = s->rsa ? kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256
                                 : kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
    if (!SecKeyIsAlgorithmSupported(s->key, kSecKeyOperationTypeSign, alg))
        return ls_fail(error, LSContainerSignerErrorIdentity, @"private key does not support the required signature algorithm");
    s->sigLen = ls_signature_bound(s->rsa, s->rsa ? SecKeyGetBlockSize(s->key)
                                                   : (size_t)[keyAttrs[(__bridge id)kSecAttrKeySizeInBits] integerValue]);
    if (s->sigLen == 0) return ls_fail(error, LSContainerSignerErrorIdentity, @"cannot determine the signature size of the signing key");
    return YES;
}

// ------------------------------------------------------------------ output

// Writes `data` to a temporary file beside `path`, syncs and closes it, then renames it over
// `path`. A failure removes the temporary file and leaves whatever was at `path` in place.
static BOOL ls_write_atomic(NSData *data, NSString *path, NSError **error) {
    if (path.length == 0) return ls_fail(error, LSContainerSignerErrorWrite, @"empty output path");
    NSString *dir = path.stringByDeletingLastPathComponent;
    NSString *tmpl = [(dir.length ? dir : @".") stringByAppendingPathComponent:
                      [NSString stringWithFormat:@".%@.XXXXXX", path.lastPathComponent]];
    const char *dst = path.fileSystemRepresentation;
    char *tmp = strdup(tmpl.fileSystemRepresentation);
    int fd = tmp ? mkstemp(tmp) : -1;
    if (fd < 0) {
        int err = errno;
        free(tmp);
        return ls_fail(error, LSContainerSignerErrorWrite, @"cannot create a temporary file next to %@: %s", path,
                       strerror(err));
    }
    const uint8_t *p = data.bytes;
    size_t left = data.length;
    bool ok = true;
    while (ok && left) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) ok = false;
        else { p += n; left -= (size_t)n; }
    }
    ok = ok && fchmod(fd, 0644) == 0 && fsync(fd) == 0;
    int err = errno;
    ok = close(fd) == 0 && ok;
    if (!ok || rename(tmp, dst) != 0) {
        if (ok) err = errno;
        unlink(tmp);
        free(tmp);
        return ls_fail(error, LSContainerSignerErrorWrite, @"cannot write %@: %s", path, strerror(err));
    }
    free(tmp);
    return YES;
}

// ---------------------------------------------------------------- summary

@implementation LSCertificateSummary
+ (instancetype)summaryOfCertificate:(NSData *)der {
    ls_cert_info info;
    if (![der isKindOfClass:NSData.class] || !ls_parse_certificate(der, &info)) return nil;
    LSCertificateSummary *summary = [self new];
    summary->_commonName = [info.subjectCN copy];
    summary->_teamIdentifier = [info.subjectOU copy];
    summary->_notBefore = info.notBefore;
    summary->_notAfter = info.notAfter;
    summary->_sha1Fingerprint = ls_hex(ls_sha1(der)).uppercaseString;
    summary->_codeSigning = info.codeSigning;
    return summary;
}
@end

// ------------------------------------------------------------------ signing

static bool ls_key_access_denied(NSError *e) {
    return [e.domain isEqual:NSOSStatusErrorDomain] &&
           (e.code == errSecUserCanceled || e.code == errSecAuthFailed || e.code == errSecInteractionNotAllowed);
}

BOOL LSSignContainerWithKey(NSString *inputPath, NSString *outputPath, SecKeyRef privateKey, NSData *leafDER,
                            NSArray<NSData *> *certificates, NSString *ident, NSString **cdhashOut,
                            NSError **error) {
    if (cdhashOut) *cdhashOut = nil;
    if (!ls_valid_identifier(ident))
        return ls_fail(error, LSContainerSignerErrorIdentity,
                       @"invalid identifier '%@': need 1-%d characters from [A-Za-z0-9._-] starting with a letter or digit",
                       ls_escape(ident, LS_MAX_SHOWN), LS_MAX_IDENT);

    // The identity first: a container is never read for a signer that cannot sign.
    NSDate *now = [NSDate date];
    ls_cert_info leaf;
    if (!privateKey || !ls_parse_certificate(leafDER, &leaf))
        return ls_fail(error, LSContainerSignerErrorIdentity, @"the signing certificate cannot be read");
    if (!leaf.codeSigning)
        return ls_fail(error, LSContainerSignerErrorIdentity, @"'%@' is not a code-signing certificate",
                       ls_escape(leaf.subjectCN, LS_MAX_SHOWN));
    if (!ls_cert_valid_at(&leaf, now))
        return ls_fail(error, LSContainerSignerErrorIdentity, @"'%@' is not valid now (valid %@ to %@)",
                       ls_escape(leaf.subjectCN, LS_MAX_SHOWN), ls_utc_string(leaf.notBefore, @"yyyy-MM-dd"),
                       ls_utc_string(leaf.notAfter, @"yyyy-MM-dd"));
    if (!leaf.subjectOU || !ls_valid_identifier(leaf.subjectOU))
        return ls_fail(error, LSContainerSignerErrorIdentity, @"'%@' carries no usable Team ID (subject OU)",
                       ls_escape(leaf.subjectCN, LS_MAX_SHOWN));
    NSString *chainProblem = nil;
    NSArray<NSData *> *certs = ls_select_chain(leafDER, certificates, now, &chainProblem);
    if (!certs) return ls_fail(error, LSContainerSignerErrorChain, @"%@", chainProblem);
    ls_signer signer = { .key = privateKey, .certs = certs, .cn = leaf.subjectCN, .team = leaf.subjectOU,
                         .issuerTLV = leaf.issuerTLV, .serialTLV = leaf.serialTLV };
    if (!ls_signer_key_setup(&signer, error)) return NO;

    NSError *readError = nil;
    NSData *input = [NSData dataWithContentsOfFile:inputPath options:NSDataReadingMappedIfSafe error:&readError];
    if (!input)
        return ls_fail(error, LSContainerSignerErrorUnreadableInput, @"cannot read %@: %@", inputPath.lastPathComponent,
                       readError.localizedDescription ?: @"unknown error");
    ls_buf fb = ls_buf_from_data(input);
    ls_macho m;
    if (!ls_parse_macho(fb, &m, error)) return NO;

    // LC_CODE_SIGNATURE is stamped into the header pad right after the load commands, so no file
    // offset moves. Those bytes must lie inside __TEXT and be zero: data of a load command this
    // parser does not model is never overwritten.
    size_t freeSpace = m.contentStart - m.cmdsEnd;
    if (freeSpace < 16)
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"no room for LC_CODE_SIGNATURE: %zu bytes of header pad, need 16", freeSpace);
    if (m.cmdsEnd + 16 > m.textFilesize)
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"no room for LC_CODE_SIGNATURE inside __TEXT (%#llx bytes, load commands end at %#zx)",
                       m.textFilesize, m.cmdsEnd);
    if (!ls_all_zero(fb.p + m.cmdsEnd, 16))
        return ls_fail(error, LSContainerSignerErrorMalformedInput,
                       @"header pad after the load commands (%#zx) is not zero-filled", m.cmdsEnd);

    uint64_t sigOff = ((uint64_t)input.length + 15) & ~(uint64_t)15;
    if (sigOff > UINT32_MAX) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"input too large");
    uint32_t codeLimit = (uint32_t)sigOff;
    NSUInteger nCodeSlots = (NSUInteger)((sigOff + LS_PAGE_SIZE - 1) / LS_PAGE_SIZE);
    NSData *reqs = ls_build_requirements(ident, signer.cn);
    NSString *signingTime = ls_utc_string(now, @"yyMMddHHmmss'Z'");

    // datasize is part of the hashed load commands, so it must not depend on the actual (for
    // ECDSA, variable) signature length: room is reserved for the largest signature the key can
    // produce and the superblob, whose own length field carries the real size, is zero-padded.
    NSData *probeCMS = ls_build_cms(signer.certs, signer.issuerTLV, signer.serialTLV,
                                    ls_signed_attrs_content([NSMutableData dataWithLength:LS_HASH_SIZE], signingTime),
                                    [NSMutableData dataWithLength:signer.sigLen], signer.rsa);
    NSUInteger cdLen = ls_cd_length(ident, signer.team, nCodeSlots);
    uint64_t superblobLen = 36 + cdLen + reqs.length + 8 + probeCMS.length;
    uint64_t datasize = (superblobLen + 15) & ~(uint64_t)15;
    if (datasize > UINT32_MAX) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"signature too large");
    uint64_t fileEnd = sigOff + datasize;

    // Stamp LC_CODE_SIGNATURE, patch ncmds/sizeofcmds and grow __LINKEDIT (the last segment,
    // ending at EOF) over the signature.
    NSMutableData *img = [NSMutableData dataWithData:input];
    uint8_t csCmd[16] = { LS_LC_CODE_SIGNATURE, 0, 0, 0, 16 };
    ls_put32le(csCmd + 8, (uint32_t)sigOff);
    ls_put32le(csCmd + 12, (uint32_t)datasize);
    [img replaceBytesInRange:NSMakeRange(m.cmdsEnd, 16) withBytes:csCmd length:16];
    uint8_t *b = img.mutableBytes;
    ls_put32le(b + 16, m.ncmds + 1);
    ls_put32le(b + 20, m.sizeofcmds + 16);
    uint64_t leFilesize = fileEnd - m.leFileoff;
    uint64_t leVmsize = MAX(m.leVmsize, (leFilesize + 0x3fff) & ~(uint64_t)0x3fff);
    if (leVmsize > UINT64_MAX - m.leVmaddr)
        return ls_fail(error, LSContainerSignerErrorMalformedInput, @"__LINKEDIT VM range would wrap");
    ls_put64le(b + m.linkeditCmdOff + 32, leVmsize);
    ls_put64le(b + m.linkeditCmdOff + 48, leFilesize);
    [img setLength:(NSUInteger)sigOff];

    NSMutableArray<NSData *> *pageHashes = [NSMutableArray arrayWithCapacity:nCodeSlots];
    const uint8_t *pages = img.bytes;
    for (NSUInteger i = 0; i < nCodeSlots; i++) {
        uint64_t start = i * (uint64_t)LS_PAGE_SIZE;
        uint64_t len = MIN((uint64_t)LS_PAGE_SIZE, sigOff - start);
        uint8_t md[LS_HASH_SIZE];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_SHA256(pages + start, (CC_LONG)len, md);
#pragma clang diagnostic pop
        [pageHashes addObject:[NSData dataWithBytes:md length:LS_HASH_SIZE]];
    }
    NSData *cd = ls_build_code_directory(ident, signer.team, 0, codeLimit, m.textFileoff, m.textFilesize,
                                         m.filetype == LS_MH_EXECUTE ? LS_CS_EXECSEG_MAIN_BINARY : 0,
                                         ls_sha256(reqs), pageHashes);
    if (cd.length != cdLen)
        return ls_fail(error, LSContainerSignerErrorSignature, @"CodeDirectory length mismatch (internal error)");
    NSData *cdHash = ls_sha256(cd);

    NSData *attrsContent = ls_signed_attrs_content(cdHash, signingTime);
    CFErrorRef signError = NULL;
    NSData *sig = CFBridgingRelease(SecKeyCreateSignature(
        signer.key, signer.rsa ? kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256
                               : kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        (__bridge CFDataRef)ls_der(0x31, attrsContent), &signError));
    if (!sig) {
        NSError *e = CFBridgingRelease(signError);
        if (ls_key_access_denied(e))
            return ls_fail(error, LSContainerSignerErrorKeyDenied, @"the keychain did not release the signing key: %@",
                           e.localizedDescription);
        return ls_fail(error, LSContainerSignerErrorSignature, @"SecKeyCreateSignature failed: %@",
                       e.localizedDescription ?: @"unknown error");
    }
    if (sig.length > signer.sigLen)
        return ls_fail(error, LSContainerSignerErrorSignature, @"signature of %lu bytes exceeds the reserved %zu",
                       (unsigned long)sig.length, signer.sigLen);
    NSData *cms = ls_build_cms(signer.certs, signer.issuerTLV, signer.serialTLV, attrsContent, sig, signer.rsa);
    if (cms.length > probeCMS.length)
        return ls_fail(error, LSContainerSignerErrorSignature, @"CMS exceeds its reservation (internal error)");

    // Three blobs and no more: an entitlements slot, even an empty one, makes iOS refuse the library.
    NSMutableData *superblob = [NSMutableData data];
    uint32_t cdOff = 36, reqOff = cdOff + (uint32_t)cd.length, cmsOff = reqOff + (uint32_t)reqs.length;
    ls_be32(superblob, LS_MAGIC_SUPERBLOB);
    ls_be32(superblob, cmsOff + 8 + (uint32_t)cms.length);
    ls_be32(superblob, 3);
    ls_be32(superblob, 0);                    ls_be32(superblob, cdOff);
    ls_be32(superblob, LS_SLOT_REQUIREMENTS); ls_be32(superblob, reqOff);
    ls_be32(superblob, LS_SLOT_CMS);          ls_be32(superblob, cmsOff);
    [superblob appendData:cd];
    [superblob appendData:reqs];
    ls_be32(superblob, LS_MAGIC_BLOBWRAPPER);
    ls_be32(superblob, (uint32_t)cms.length + 8);
    [superblob appendData:cms];
    if (superblob.length > datasize)
        return ls_fail(error, LSContainerSignerErrorSignature, @"superblob exceeds its reservation (internal error)");
    [img appendData:superblob];
    [img setLength:(NSUInteger)fileEnd];

    if (!ls_write_atomic(img, outputPath, error)) return NO;
    if (cdhashOut) *cdhashOut = ls_hex(cdHash);
    return YES;
}

BOOL LSSignContainer(NSString *inputPath, NSString *outputPath, SecIdentityRef identity,
                     NSArray<NSData *> *certificates, NSString *identifier, NSString **cdhash, NSError **error) {
    if (cdhash) *cdhash = nil;
    SecCertificateRef leaf = NULL;
    if (!identity || SecIdentityCopyCertificate(identity, &leaf) != errSecSuccess || !leaf)
        return ls_fail(error, LSContainerSignerErrorIdentity, @"the signing identity has no certificate");
    NSData *leafDER = CFBridgingRelease(SecCertificateCopyData(leaf));
    NSMutableArray<NSData *> *candidates = [NSMutableArray array];
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trust = NULL;
    if (SecTrustCreateWithCertificates(leaf, policy, &trust) == errSecSuccess && trust) {
        (void)SecTrustEvaluateWithError(trust, NULL); // builds the chain whether trusted or not
        CFArrayRef chain = SecTrustCopyCertificateChain(trust);
        if (chain) {
            for (CFIndex i = 1; i < CFArrayGetCount(chain); i++)
                [candidates addObject:CFBridgingRelease(SecCertificateCopyData(
                    (SecCertificateRef)CFArrayGetValueAtIndex(chain, i)))];
            CFRelease(chain);
        }
        CFRelease(trust);
    }
    CFRelease(policy);
    CFRelease(leaf);
    [candidates addObjectsFromArray:certificates];
    SecKeyRef key = NULL;
    if (SecIdentityCopyPrivateKey(identity, &key) != errSecSuccess || !key)
        return ls_fail(error, LSContainerSignerErrorIdentity, @"the signing identity has no private key");
    BOOL signedOK = LSSignContainerWithKey(inputPath, outputPath, key, leafDER, candidates, identifier, cdhash, error);
    CFRelease(key);
    return signedOK;
}
