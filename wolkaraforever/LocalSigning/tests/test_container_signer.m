// The on-device container signer: the signature's shape, its refusals, and how it writes.
//
// usage: test_container_signer <unsigned arm64 dylib> <empty output directory>
//
// The identities are made here in memory: a self-signed root, an intermediate it issues and a
// code-signing leaf the intermediate issues, so the chain selection runs as it does with Apple's
// WWDR certificates. Signed outputs are left in the output directory as rsa.dylib and ec.dylib
// for the wrapper script, which checks them with codesign and with the platform's own verifier.

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonCrypto.h>
#import "LSContainerSigner.h"

static int failures;
static int checks;
#define CHECK(condition, message) do { checks++; if (!(condition)) { fprintf(stderr, "FAIL: %s\n", message); failures++; } } while (0)

static const char kTeam[] = "TESTTEAM01";

#pragma mark DER

static NSData *Der(uint8_t tag, NSData *content) {
    NSMutableData *d = [NSMutableData dataWithBytes:&tag length:1];
    size_t len = content.length;
    if (len < 0x80) {
        uint8_t b = (uint8_t)len;
        [d appendBytes:&b length:1];
    } else {
        uint8_t tmp[8];
        unsigned n = 0;
        for (size_t v = len; v; v >>= 8) tmp[7 - n++] = (uint8_t)v;
        uint8_t head = 0x80 | (uint8_t)n;
        [d appendBytes:&head length:1];
        [d appendBytes:tmp + 8 - n length:n];
    }
    [d appendData:content];
    return d;
}
static NSData *Bytes(const void *p, size_t n) { return [NSData dataWithBytes:p length:n]; }
static NSData *Cat(NSArray<NSData *> *parts) {
    NSMutableData *d = [NSMutableData data];
    for (NSData *part in parts) [d appendData:part];
    return d;
}
static NSData *Oid(const uint8_t *oid, size_t n) { return Der(0x06, Bytes(oid, n)); }

static const uint8_t kOidRSA[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
static const uint8_t kOidSHA256RSA[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
static const uint8_t kOidSHA256ECDSA[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
static const uint8_t kOidECPublicKey[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
static const uint8_t kOidP256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };

static BOOL IsRSA(SecKeyRef key) {
    NSDictionary *a = CFBridgingRelease(SecKeyCopyAttributes(key));
    return [a[(__bridge id)kSecAttrKeyType] isEqual:(__bridge id)kSecAttrKeyTypeRSA];
}

static SecKeyRef NewKey(BOOL ec) {
    NSDictionary *params = @{
        (__bridge id)kSecAttrKeyType: ec ? (__bridge id)kSecAttrKeyTypeECSECPrimeRandom : (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits: ec ? @256 : @2048,
        (__bridge id)kSecAttrIsPermanent: @NO,
    };
    return SecKeyCreateRandomKey((__bridge CFDictionaryRef)params, NULL);
}

static NSData *Name(NSString *cn, NSString *ou) {
    static const uint8_t kCN[] = { 0x55, 0x04, 0x03 }, kOU[] = { 0x55, 0x04, 0x0b };
    NSMutableArray *rdns = [NSMutableArray array];
    [rdns addObject:Der(0x31, Der(0x30, Cat(@[Oid(kCN, 3), Der(0x0c, [cn dataUsingEncoding:NSUTF8StringEncoding])])))];
    if (ou) [rdns addObject:Der(0x31, Der(0x30, Cat(@[Oid(kOU, 3), Der(0x0c, [ou dataUsingEncoding:NSUTF8StringEncoding])])))];
    return Der(0x30, Cat(rdns));
}

static NSData *Time(NSDate *date) {
    NSDateFormatter *f = [NSDateFormatter new];
    f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    f.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    f.dateFormat = @"yyMMddHHmmss'Z'";
    return Der(0x17, [[f stringFromDate:date] dataUsingEncoding:NSASCIIStringEncoding]);
}

static NSData *Spki(SecKeyRef pub) {
    NSData *raw = CFBridgingRelease(SecKeyCopyExternalRepresentation(pub, NULL));
    NSData *alg = IsRSA(pub) ? Der(0x30, Cat(@[Oid(kOidRSA, sizeof kOidRSA), Bytes("\x05\x00", 2)]))
                             : Der(0x30, Cat(@[Oid(kOidECPublicKey, sizeof kOidECPublicKey), Oid(kOidP256, sizeof kOidP256)]));
    return Der(0x30, Cat(@[alg, Der(0x03, Cat(@[Bytes("\0", 1), raw]))]));
}

typedef enum { CertLeaf, CertLeafNoEKU, CertCA } CertKind;

static NSData *Certificate(NSData *subject, SecKeyRef subjectKey, NSData *issuer, SecKeyRef issuerKey,
                           uint8_t serial, NSTimeInterval from, NSTimeInterval to, CertKind kind) {
    static const uint8_t kKeyUsage[] = { 0x55, 0x1d, 0x0f }, kExtKeyUsage[] = { 0x55, 0x1d, 0x25 },
                         kBasic[] = { 0x55, 0x1d, 0x13 },
                         kCodeSigning[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    SecKeyRef pub = SecKeyCopyPublicKey(subjectKey);
    BOOL rsa = IsRSA(issuerKey);
    NSData *sigAlg = rsa ? Der(0x30, Cat(@[Oid(kOidSHA256RSA, sizeof kOidSHA256RSA), Bytes("\x05\x00", 2)]))
                         : Der(0x30, Oid(kOidSHA256ECDSA, sizeof kOidSHA256ECDSA));
    NSMutableArray *exts = [NSMutableArray array];
    [exts addObject:Der(0x30, Cat(@[Oid(kKeyUsage, 3), Bytes("\x01\x01\xff", 3),
        Der(0x04, kind == CertCA ? Bytes("\x03\x02\x01\x06", 4) : Bytes("\x03\x02\x07\x80", 4))]))];
    if (kind == CertCA)
        [exts addObject:Der(0x30, Cat(@[Oid(kBasic, 3), Bytes("\x01\x01\xff", 3), Der(0x04, Bytes("\x30\x03\x01\x01\xff", 5))]))];
    if (kind == CertLeaf)
        [exts addObject:Der(0x30, Cat(@[Oid(kExtKeyUsage, 3), Der(0x04, Der(0x30, Oid(kCodeSigning, sizeof kCodeSigning)))]))];
    NSData *tbs = Der(0x30, Cat(@[Der(0xa0, Der(0x02, Bytes("\x02", 1))), Der(0x02, Bytes(&serial, 1)), sigAlg, issuer,
        Der(0x30, Cat(@[Time([NSDate dateWithTimeIntervalSinceNow:from]), Time([NSDate dateWithTimeIntervalSinceNow:to])])),
        subject, Spki(pub), Der(0xa3, Der(0x30, Cat(exts)))]));
    CFRelease(pub);
    NSData *sig = CFBridgingRelease(SecKeyCreateSignature(issuerKey,
        rsa ? kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256 : kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        (__bridge CFDataRef)tbs, NULL));
    return Der(0x30, Cat(@[tbs, sigAlg, Der(0x03, Cat(@[Bytes("\0", 1), sig]))]));
}

#pragma mark Reading what was written

static uint32_t BE32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t BE64(const uint8_t *p) { return (uint64_t)BE32(p) << 32 | BE32(p + 4); }
static uint32_t LE32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static NSData *SHA256(const void *p, size_t n) {
    uint8_t md[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256(p, (CC_LONG)n, md);
#pragma clang diagnostic pop
    return Bytes(md, sizeof md);
}

static BOOL Contains(NSData *haystack, NSData *needle) {
    return [haystack rangeOfData:needle options:0 range:NSMakeRange(0, haystack.length)].location != NSNotFound;
}

// Checks the signature of `signedFile` against the shape a page container must have.
static void CheckShape(NSData *signedFile, NSData *input, NSArray<NSData *> *embedded, const char *what) {
    char message[256];
#define SHAPE(condition, text) do { snprintf(message, sizeof message, "%s: %s", what, text); CHECK(condition, message); } while (0)
    const uint8_t *b = signedFile.bytes;
    uint32_t ncmds = LE32(b + 16), sizeofcmds = LE32(b + 20), sigOff = 0, sigSize = 0;
    for (uint32_t i = 0, off = 32; i < ncmds && off + 8 <= 32 + sizeofcmds; i++, off += LE32(b + off + 4))
        if (LE32(b + off) == 0x1d) { sigOff = LE32(b + off + 8); sigSize = LE32(b + off + 12); }
    SHAPE(sigOff && sigOff + sigSize == signedFile.length, "one LC_CODE_SIGNATURE at the end of the file");
    if (!sigOff || sigOff + sigSize != signedFile.length) return;
    const uint8_t *sb = b + sigOff;
    SHAPE(BE32(sb) == 0xfade0cc0u, "superblob magic");
    SHAPE(BE32(sb + 8) == 3, "three blobs: CodeDirectory, requirements, CMS");
    uint32_t types[3] = { BE32(sb + 12), BE32(sb + 20), BE32(sb + 28) };
    SHAPE(types[0] == 0 && types[1] == 2 && types[2] == 0x10000, "slots 0, 2 and 0x10000 and no entitlements slot");
    NSData *superblob = Bytes(sb, BE32(sb + 4));
    uint8_t ent[4] = { 0xfa, 0xde, 0x71, 0x71 }, derEnt[4] = { 0xfa, 0xde, 0x71, 0x72 };
    SHAPE(!Contains(superblob, Bytes(ent, 4)) && !Contains(superblob, Bytes(derEnt, 4)), "no entitlements blob of either kind");

    const uint8_t *cd = sb + BE32(sb + 16), *req = sb + BE32(sb + 24);
    SHAPE(BE32(cd) == 0xfade0c02u && BE32(cd + 8) == 0x20400, "CodeDirectory v0x20400");
    SHAPE(BE32(cd + 12) == 0, "CodeDirectory flags 0 (no adhoc, runtime or linker-signed)");
    SHAPE(BE32(cd + 24) == 2, "two special slots: requirements and Info.plist");
    SHAPE(cd[36] == 32 && cd[37] == 2 && cd[39] == 14, "SHA-256 hashes of 16 KiB pages");
    SHAPE(BE64(cd + 64) == 0 && BE64(cd + 72) == LE32(b + 32 + 48) && BE64(cd + 80) == 0,
          "execSeg covers __TEXT with flags 0");
    const char *ident = (const char *)cd + BE32(cd + 20), *team = (const char *)cd + BE32(cd + 48);
    SHAPE(BE32(cd + 48) && strcmp(team, kTeam) == 0, "Team ID is the leaf's OU");
    SHAPE(strcmp(ident, LSPageContainerIdentifier.UTF8String) == 0, "identifier tolkara.page-container");
    const uint8_t *hashes = cd + BE32(cd + 16);
    uint8_t zero[32] = { 0 };
    SHAPE(memcmp(hashes - 32, zero, 32) == 0, "Info.plist slot is zero");
    SHAPE([SHA256(req, BE32(req + 4)) isEqualToData:Bytes(hashes - 64, 32)], "requirements slot hashes the DR");
    uint32_t codeLimit = BE32(cd + 32), pages = BE32(cd + 28);
    SHAPE(codeLimit == sigOff && pages == (codeLimit + 16383) / 16384, "code limit and page count end at the signature");
    BOOL pagesMatch = YES;
    for (uint32_t i = 0; i < pages; i++) {
        uint32_t len = MIN(16384u, codeLimit - i * 16384);
        if (![SHA256(b + i * 16384, len) isEqualToData:Bytes(hashes + 32 * i, 32)]) pagesMatch = NO;
    }
    SHAPE(pagesMatch, "every page hash matches the signed file");
    NSData *cms = Bytes(sb + BE32(sb + 32) + 8, BE32(sb + BE32(sb + 32) + 4) - 8);
    BOOL allCertificates = YES;
    for (NSData *der in embedded) if (!Contains(cms, der)) allCertificates = NO;
    SHAPE(allCertificates, "the CMS embeds the leaf and its chain");
    size_t header = 32 + sizeofcmds;
    SHAPE(signedFile.length > input.length && header < input.length &&
          memcmp(b + header, (const uint8_t *)input.bytes + header, input.length - header) == 0,
          "everything after the load commands is the input unchanged");
#undef SHAPE
}

static NSArray<NSString *> *Listing(NSString *directory) {
    return [[NSFileManager.defaultManager contentsOfDirectoryAtPath:directory error:NULL]
               sortedArrayUsingSelector:@selector(compare:)];
}

static void ExpectError(BOOL ok, NSError *error, LSContainerSignerError code, const char *what) {
    char message[256];
    snprintf(message, sizeof message, "%s: refused with code %ld (got %s, code %ld: %s)", what, (long)code,
             ok ? "success" : "failure", (long)error.code, error.localizedDescription.UTF8String ?: "");
    CHECK(!ok && [error.domain isEqualToString:LSContainerSignerErrorDomain] && error.code == code, message);
}

// Prepares a signer and signs `input`, the way LSContainerJob does without the keychain.
static NSData *Sign(NSData *input, SecKeyRef key, NSData *leaf, NSArray<NSData *> *chain, NSString *identifier,
                    NSData **cdhash, NSError **error) {
    LSContainerSigner *signer = [LSContainerSigner signerWithKey:key leafCertificate:leaf certificates:chain
                                                       identifier:identifier error:error];
    return [signer signContainer:input cdhash:cdhash error:error];
}

static BOOL HasHiddenFile(NSString *directory) {
    for (NSString *name in Listing(directory)) if ([name hasPrefix:@"."]) return YES;
    return NO;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 3) { fprintf(stderr, "usage: %s <unsigned dylib> <output directory>\n", argv[0]); return 2; }
        NSString *out = @(argv[2]);
        NSData *input = [NSData dataWithContentsOfFile:@(argv[1])];
        CHECK(input.length > 32, "the fixture is readable");
        if (!input.length) return 1;

        NSString *team = @(kTeam);
        SecKeyRef rootKey = NewKey(NO), interKey = NewKey(NO), rsaLeafKey = NewKey(NO), ecLeafKey = NewKey(YES);
        NSData *rootName = Name(@"Test Root CA", nil), *interName = Name(@"Test Worldwide Developer Relations", @"G3");
        NSData *leafName = Name(@"Apple Development: Test Signer (XXXXXXXXXX)", team);
        NSData *root = Certificate(rootName, rootKey, rootName, rootKey, 1, -86400, 86400 * 3650, CertCA);
        NSData *inter = Certificate(interName, interKey, rootName, rootKey, 2, -86400, 86400 * 3650, CertCA);
        NSData *rsaLeaf = Certificate(leafName, rsaLeafKey, interName, interKey, 3, -3600, 86400 * 365, CertLeaf);
        NSData *ecLeaf = Certificate(leafName, ecLeafKey, interName, interKey, 4, -3600, 86400 * 365, CertLeaf);
        NSData *noEKU = Certificate(leafName, rsaLeafKey, interName, interKey, 5, -3600, 86400 * 365, CertLeafNoEKU);
        NSData *expired = Certificate(leafName, rsaLeafKey, interName, interKey, 6, -86400 * 10, -86400, CertLeaf);
        NSData *noTeam = Certificate(Name(@"Apple Development: No Team", nil), rsaLeafKey, interName, interKey, 7,
                                     -3600, 86400 * 365, CertLeaf);
        NSArray<NSData *> *chain = @[root, inter];

        LSCertificateSummary *summary = [LSCertificateSummary summaryOfCertificate:rsaLeaf];
        CHECK(summary && [summary.teamIdentifier isEqualToString:team] && summary.codeSigning && !summary.expired &&
              summary.sha1Fingerprint.length == 40, "a leaf summarises with its Team ID, EKU and fingerprint");
        CHECK([LSCertificateSummary summaryOfCertificate:expired].expired, "an expired leaf summarises as expired");
        CHECK(![LSCertificateSummary summaryOfCertificate:[NSData dataWithBytes:"\x30\x03\x02\x01\x01" length:5]],
              "a non-certificate has no summary");

        // --- Signing, both key types ------------------------------------------------------
        NSData *cdhash = nil;
        NSError *error = nil;
        NSData *rsaSigned = Sign(input, rsaLeafKey, rsaLeaf, chain, LSPageContainerIdentifier, &cdhash, &error);
        CHECK(rsaSigned != nil, error.localizedDescription.UTF8String ?: "RSA signing succeeds");
        CHECK(cdhash.length == 32, "the CodeDirectory hash comes back as 32 bytes");
        if (rsaSigned) CheckShape(rsaSigned, input, @[inter, root, rsaLeaf], "RSA");
        error = nil;
        NSData *ecSigned = Sign(input, ecLeafKey, ecLeaf, chain, LSPageContainerIdentifier, NULL, &error);
        CHECK(ecSigned != nil, error.localizedDescription.UTF8String ?: "P-256 signing succeeds");
        if (ecSigned) CheckShape(ecSigned, input, @[inter, root, ecLeaf], "P-256");
        CHECK(Sign(input, rsaLeafKey, rsaLeaf, @[inter], LSPageContainerIdentifier, NULL, NULL) != nil,
              "signing with the intermediate alone succeeds; the root is optional");
        LSContainerSigner *reused = [LSContainerSigner signerWithKey:rsaLeafKey leafCertificate:rsaLeaf
                                                        certificates:chain identifier:LSPageContainerIdentifier error:NULL];
        CHECK([reused signContainer:input cdhash:NULL error:NULL] && [reused signContainer:input cdhash:NULL error:NULL],
              "one prepared signer signs more than one container");
        CHECK(LSWriteFileAtomically(rsaSigned, [out stringByAppendingPathComponent:@"rsa.dylib"], NULL) &&
              LSWriteFileAtomically(ecSigned, [out stringByAppendingPathComponent:@"ec.dylib"], NULL),
              "the signed containers are written for the wrapper's checks");

        // --- Refusals of the container ----------------------------------------------------
        NSMutableData *fat = [input mutableCopy];
        memcpy(fat.mutableBytes, "\xca\xfe\xba\xbe", 4);
        NSMutableData *x86 = [input mutableCopy];
        memcpy((uint8_t *)x86.mutableBytes + 4, "\x07\x00\x00\x01", 4);
        NSMutableData *executable = [input mutableCopy];
        memcpy((uint8_t *)executable.mutableBytes + 12, "\x02\x00\x00\x00", 4);
        NSMutableData *badCommand = [input mutableCopy];
        memset((uint8_t *)badCommand.mutableBytes + 36, 0xff, 4); // first load command's cmdsize
        NSMutableData *hugeCommands = [input mutableCopy];
        memset((uint8_t *)hugeCommands.mutableBytes + 20, 0x7f, 4); // sizeofcmds past the end
        NSMutableData *dirtyPad = [input mutableCopy];
        ((uint8_t *)dirtyPad.mutableBytes)[32 + LE32((const uint8_t *)input.bytes + 20)] = 0x5a;
        struct { const char *what; NSData *data; } malformed[] = {
            { "an empty file", [NSData data] },
            { "a truncated header", [input subdataWithRange:NSMakeRange(0, 20)] },
            { "a fat file", fat },
            { "a non-arm64 file", x86 },
            { "an executable instead of a dylib", executable },
            { "a malformed load command", badCommand },
            { "load commands past the end", hugeCommands },
            { "a truncated file", [input subdataWithRange:NSMakeRange(0, input.length - 64)] },
            { "a dirty header pad", dirtyPad },
            { "an already signed container", rsaSigned ?: [NSData data] },
        };
        for (size_t i = 0; i < sizeof malformed / sizeof malformed[0]; i++) {
            error = nil;
            NSData *result = Sign(malformed[i].data, rsaLeafKey, rsaLeaf, chain, LSPageContainerIdentifier, NULL, &error);
            ExpectError(result != nil, error, LSContainerSignerErrorMalformedInput, malformed[i].what);
        }

        // --- Refusals of the identity -----------------------------------------------------
        struct { const char *what; NSData *leaf; NSArray *candidates; NSString *identifier; LSContainerSignerError code; } identity[] = {
            { "a leaf without the code-signing EKU", noEKU, chain, LSPageContainerIdentifier, LSContainerSignerErrorIdentity },
            { "an expired leaf", expired, chain, LSPageContainerIdentifier, LSContainerSignerErrorIdentity },
            { "a leaf without a Team ID", noTeam, chain, LSPageContainerIdentifier, LSContainerSignerErrorIdentity },
            { "bytes that are no certificate", [NSData dataWithBytes:"junk" length:4], chain, LSPageContainerIdentifier,
              LSContainerSignerErrorIdentity },
            { "an invalid identifier", rsaLeaf, chain, @"../escape", LSContainerSignerErrorIdentity },
            { "no intermediate among the candidates", rsaLeaf, @[root], LSPageContainerIdentifier, LSContainerSignerErrorChain },
            { "a foreign intermediate", rsaLeaf, @[Certificate(interName, rootKey, rootName, rootKey, 8, -86400, 86400, CertCA)],
              LSPageContainerIdentifier, LSContainerSignerErrorChain },
        };
        for (size_t i = 0; i < sizeof identity / sizeof identity[0]; i++) {
            error = nil;
            LSContainerSigner *signer = [LSContainerSigner signerWithKey:rsaLeafKey leafCertificate:identity[i].leaf
                                                            certificates:identity[i].candidates
                                                              identifier:identity[i].identifier error:&error];
            ExpectError(signer != nil, error, identity[i].code, identity[i].what);
        }
        // A key Security cannot sign with is refused with an error, never exited on.
        SecKeyRef publicOnly = SecKeyCopyPublicKey(ecLeafKey);
        error = nil;
        LSContainerSigner *unusable = [LSContainerSigner signerWithKey:publicOnly leafCertificate:ecLeaf certificates:chain
                                                            identifier:LSPageContainerIdentifier error:&error];
        NSData *withPublicKey = unusable ? [unusable signContainer:input cdhash:NULL error:&error] : nil;
        CHECK(!withPublicKey && (error.code == LSContainerSignerErrorIdentity || error.code == LSContainerSignerErrorSignature),
              "a public key in place of the private one is refused");
        CFRelease(publicOnly);
        CHECK([[NSData dataWithContentsOfFile:@(argv[1])] isEqualToData:input], "the input file is never modified");

        // --- Writing ----------------------------------------------------------------------
        NSString *scratch = [out stringByAppendingPathComponent:@"scratch"];
        [NSFileManager.defaultManager createDirectoryAtPath:scratch withIntermediateDirectories:NO attributes:nil error:NULL];
        NSString *target = [scratch stringByAppendingPathComponent:@"page-container.dylib"];
        [[@"the container that was here before" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:target atomically:NO];
        error = nil;
        CHECK(LSWriteFileAtomically(rsaSigned, target, &error) &&
              [[NSData dataWithContentsOfFile:target] isEqualToData:rsaSigned],
              "a write replaces the container already in place");
        NSDictionary *attributes = [NSFileManager.defaultManager attributesOfItemAtPath:target error:NULL];
        CHECK(([attributes[NSFilePosixPermissions] unsignedShortValue] & 0777) == 0644, "the output is written 0644");
        CHECK(!HasHiddenFile(scratch), "a write leaves no temporary file behind");
        error = nil;
        CHECK(LSWriteFileAtomically(rsaSigned, [scratch stringByAppendingPathComponent:@"fresh.dylib"], &error),
              "a write creates a file that was not there");
        error = nil;
        BOOL wrote = LSWriteFileAtomically(rsaSigned, [out stringByAppendingPathComponent:@"absent/page-container.dylib"], &error);
        ExpectError(wrote, error, LSContainerSignerErrorWrite, "an output directory that does not exist");
        CHECK(![NSFileManager.defaultManager fileExistsAtPath:[out stringByAppendingPathComponent:@"absent"]],
              "a failed write creates nothing");
        NSString *locked = [out stringByAppendingPathComponent:@"locked"];
        [NSFileManager.defaultManager createDirectoryAtPath:locked withIntermediateDirectories:NO
                                                 attributes:@{NSFilePosixPermissions: @0555} error:NULL];
        error = nil;
        wrote = LSWriteFileAtomically(rsaSigned, [locked stringByAppendingPathComponent:@"page-container.dylib"], &error);
        ExpectError(wrote, error, LSContainerSignerErrorWrite, "a directory that cannot be written");
        CHECK([error.localizedDescription containsString:@"ermission"], "the write error names the system's reason");
        [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions: @0755} ofItemAtPath:locked error:NULL];
        [NSFileManager.defaultManager removeItemAtPath:locked error:NULL];
        [NSFileManager.defaultManager removeItemAtPath:scratch error:NULL];

        CFRelease(rootKey); CFRelease(interKey); CFRelease(rsaLeafKey); CFRelease(ecLeafKey);
    }
    if (failures) { fprintf(stderr, "CONTAINER-SIGNER FAIL: %d of %d checks\n", failures, checks); return 1; }
    printf("CONTAINER-SIGNER PASS: %d checks\n", checks);
    return 0;
}
