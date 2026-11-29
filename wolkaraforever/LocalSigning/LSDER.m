#import "LSDER.h"

#include <time.h>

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

NSData *ls_der(uint8_t tag, NSData *content) {
    NSMutableData *d = [NSMutableData data];
    ls_der_tag(d, tag, content);
    return d;
}

NSData *ls_der_oid(const uint8_t *bytes, size_t n) {
    return ls_der(0x06, [NSData dataWithBytes:bytes length:n]);
}

NSData *ls_alg_seq(const uint8_t *oid, size_t oidLen, BOOL withNull) {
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

bool ls_parse_certificate(NSData *der, ls_cert_info *info) {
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

bool ls_cert_valid_at(const ls_cert_info *ci, NSDate *now) {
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

NSArray<NSData *> *ls_select_chain(NSData *leafDER, NSArray<NSData *> *candidates, NSDate *now,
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
