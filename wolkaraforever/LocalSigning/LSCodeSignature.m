#import "LSCodeSignature.h"

#import "LSDER.h"

#define LS_PAGE_BITS 14
#define LS_PAGE_SIZE (1u << LS_PAGE_BITS)

// Blob magics / types (big-endian on disk).
#define LS_MAGIC_SUPERBLOB 0xfade0cc0u
#define LS_MAGIC_CODEDIRECTORY 0xfade0c02u
#define LS_MAGIC_REQUIREMENTS 0xfade0c01u
#define LS_MAGIC_REQUIREMENT 0xfade0c00u
#define LS_MAGIC_BLOBWRAPPER 0xfade0b01u
#define LS_SLOT_REQUIREMENTS 2u
#define LS_SLOT_CMS 0x10000u
#define LS_CD_VERSION 0x20400u

static void ls_pad4(NSMutableData *d) {
    uint8_t z[3] = {0, 0, 0};
    NSUInteger pad = (4 - d.length % 4) % 4;
    if (pad) [d appendBytes:z length:pad];
}

// Designated requirement, expression form, mirroring Apple's layout:
//   identifier IDENT and anchor apple generic and
//   certificate leaf[subject.CN] = CN and
//   certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */
NSData *ls_build_requirements(NSString *ident, NSString *leafCN) {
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

NSUInteger ls_cd_length(NSString *ident, NSString *team, NSUInteger nCodeSlots) {
    return 0x58 + [ident dataUsingEncoding:NSUTF8StringEncoding].length + 1 +
           (team ? [team dataUsingEncoding:NSUTF8StringEncoding].length + 1 : 0) +
           (2 + nCodeSlots) * LS_HASH_SIZE;
}

NSData *ls_build_code_directory(NSString *ident, NSString *team, uint32_t codeLimit,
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
    ls_be32(cd, 0); // flags: no adhoc, runtime or linker-signed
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
    ls_be64(cd, 0); // execSegFlags: a library is never the main binary
    ls_pad_ident(cd, ident);
    if (team) ls_pad_ident(cd, team);
    [cd appendData:reqHash];                       // special slot -2
    uint8_t zeros[LS_HASH_SIZE] = {0};
    [cd appendBytes:zeros length:LS_HASH_SIZE];   // special slot -1 (no Info.plist)
    for (NSData *h in pageHashes) [cd appendData:h];
    return cd;
}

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
NSData *ls_signed_attrs_content(NSData *cdHash32, NSString *signingTime) {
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
NSData *ls_build_cms(NSArray<NSData *> *certDERs, NSData *issuerTLV, NSData *serialTLV,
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

// Largest signature a key produces: RSA PKCS#1 v1.5 signatures are exactly the
// modulus size (`size` = block size in bytes); an X9.62 ECDSA signature is a
// DER SEQUENCE of two INTEGERs of at most ceil(bits/8)+1 bytes each (`size` =
// key bits): 72 bytes for P-256, 104 for P-384, 141 for P-521.
size_t ls_signature_bound(BOOL rsa, size_t size) {
    if (rsa || size == 0) return size;
    size_t n = (size + 7) / 8 + 1, content = 2 * (2 + n);
    return content + (content < 128 ? 2 : 3);
}

NSUInteger ls_page_count(uint64_t length) {
    return (NSUInteger)((length + LS_PAGE_SIZE - 1) / LS_PAGE_SIZE);
}

NSArray<NSData *> *ls_page_hashes(NSData *image) {
    NSUInteger count = ls_page_count(image.length);
    NSMutableArray<NSData *> *hashes = [NSMutableArray arrayWithCapacity:count];
    for (NSUInteger i = 0; i < count; i++) {
        NSUInteger start = i * LS_PAGE_SIZE;
        [hashes addObject:ls_sha256([image subdataWithRange:NSMakeRange(start, MIN((NSUInteger)LS_PAGE_SIZE,
                                                                                  image.length - start))])];
    }
    return hashes;
}

NSData *ls_build_superblob(NSData *codeDirectory, NSData *requirements, NSData *cms) {
    // Three blobs and no more: an entitlements slot, even an empty one, makes iOS refuse the library.
    NSMutableData *superblob = [NSMutableData data];
    uint32_t cdOff = LS_SUPERBLOB_HEADER, reqOff = cdOff + (uint32_t)codeDirectory.length, cmsOff = reqOff + (uint32_t)requirements.length;
    ls_be32(superblob, LS_MAGIC_SUPERBLOB);
    ls_be32(superblob, cmsOff + 8 + (uint32_t)cms.length);
    ls_be32(superblob, 3);
    ls_be32(superblob, 0);                    ls_be32(superblob, cdOff);
    ls_be32(superblob, LS_SLOT_REQUIREMENTS); ls_be32(superblob, reqOff);
    ls_be32(superblob, LS_SLOT_CMS);          ls_be32(superblob, cmsOff);
    [superblob appendData:codeDirectory];
    [superblob appendData:requirements];
    ls_be32(superblob, LS_MAGIC_BLOBWRAPPER);
    ls_be32(superblob, (uint32_t)cms.length + 8);
    [superblob appendData:cms];
    return superblob;
}
