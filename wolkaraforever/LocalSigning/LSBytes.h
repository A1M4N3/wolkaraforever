// WolkaraForever Local signing: the byte-level helpers the Mach-O, DER and code-signature
// modules share. Header-only and static inline, so each module carries only what it uses.

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#import "LSContainerSigner.h"
#include <stdarg.h>
#include <string.h>

#define LS_HASH_SIZE 32
#define LS_MAX_IDENT 128
#define LS_MAX_SHOWN 128 // bytes of an untrusted name (certificate, segment) shown in output

static inline BOOL ls_fail(NSError **error, LSContainerSignerError code, NSString *format, ...) NS_FORMAT_FUNCTION(3, 4);
static inline BOOL ls_fail(NSError **error, LSContainerSignerError code, NSString *format, ...) {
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

// Bounds-checked reader over an immutable buffer.
typedef struct {
    const uint8_t *p;
    size_t len;
} ls_buf;

static inline ls_buf ls_buf_from_data(NSData *d) {
    ls_buf b = { (const uint8_t *)d.bytes, d.length };
    return b;
}

static inline bool ls_in_bounds(ls_buf b, size_t off, size_t n) {
    return off <= b.len && n <= b.len - off;
}

static inline bool ls_r32le(ls_buf b, size_t off, uint32_t *out) {
    if (!ls_in_bounds(b, off, 4)) return false;
    *out = (uint32_t)b.p[off] | ((uint32_t)b.p[off + 1] << 8) |
           ((uint32_t)b.p[off + 2] << 16) | ((uint32_t)b.p[off + 3] << 24);
    return true;
}

static inline bool ls_r64le(ls_buf b, size_t off, uint64_t *out) {
    uint32_t lo, hi;
    if (!ls_r32le(b, off, &lo) || !ls_r32le(b, off + 4, &hi)) return false;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return true;
}

static inline void ls_put32le(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline void ls_put64le(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline void ls_be32(NSMutableData *d, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    [d appendBytes:b length:4];
}

static inline void ls_be64(NSMutableData *d, uint64_t v) {
    ls_be32(d, (uint32_t)(v >> 32));
    ls_be32(d, (uint32_t)v);
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
// CC_SHA256/CC_SHA1 are deprecated in favor of CryptoKit (Swift-only); they
// remain the only C digest primitives available on both macOS and iOS.
static inline NSData *ls_sha256(NSData *data) {
    uint8_t md[LS_HASH_SIZE];
    CC_SHA256(data.bytes, (CC_LONG)data.length, md);
    return [NSData dataWithBytes:md length:LS_HASH_SIZE];
}

static inline NSData *ls_sha1(NSData *data) {
    uint8_t md[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(data.bytes, (CC_LONG)data.length, md);
    return [NSData dataWithBytes:md length:CC_SHA1_DIGEST_LENGTH];
}
#pragma clang diagnostic pop

static inline NSString *ls_hex(NSData *data) {
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
    const uint8_t *bytes = data.bytes;
    for (NSUInteger i = 0; i < data.length; i++) [hex appendFormat:@"%02x", bytes[i]];
    return hex;
}

// Untrusted bytes (certificate names, Mach-O segment names, paths) made safe
// to print: printable ASCII other than the backslash is kept, every other
// byte is shown as \xNN, and input past `max` bytes is cut and marked "...".
static inline NSString *ls_escape_bytes(const uint8_t *p, size_t len, size_t max) {
    NSMutableString *s = [NSMutableString stringWithCapacity:MIN(len, max) + 3];
    for (size_t i = 0; i < len && i < max; i++) {
        if (p[i] >= 0x20 && p[i] < 0x7f && p[i] != '\\') [s appendFormat:@"%c", p[i]];
        else [s appendFormat:@"\\x%02x", p[i]];
    }
    if (len > max) [s appendString:@"..."];
    return s;
}

// ls_escape_bytes over the UTF-8 form of `s` (nil gives "").
static inline NSString *ls_escape(NSString *s, size_t max) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:YES];
    return ls_escape_bytes(d.bytes, d.length, max);
}

static inline bool ls_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

static inline NSString *ls_utc_string(NSDate *date, NSString *format) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    df.dateFormat = format;
    return [df stringFromDate:date];
}

// Identifiers and team IDs: 1-128 characters from [A-Za-z0-9._-] starting with
// a letter or digit. A conservative subset of what codesign accepts; it keeps
// control characters and separators out of CodeDirectories and logs.
static inline bool ls_valid_identifier(NSString *s) {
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
