// WolkaraForever Local signing: the DER the signer reads and writes. It decodes the X.509
// fields a signature needs (names, validity, code-signing EKU, the issuer link) and chooses the
// chain to embed; it writes the definite-length TLVs the CMS is built from.

#import "LSBytes.h"
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

typedef struct {
    NSData *tbsTLV;     // raw TBSCertificate, what the issuer signed
    NSData *serialTLV;
    NSData *issuerTLV;
    NSData *subjectTLV;
    NSString *subjectCN;
    NSString *subjectOU;
    NSDate *notBefore, *notAfter;
    NSData *sigAlgOID;  // outer signatureAlgorithm OID content
    NSData *signature;  // signatureValue without the unused-bits byte
    bool selfSigned;
    bool codeSigning;   // extendedKeyUsage lists id-kp-codeSigning
} ls_cert_info;

NSData *ls_der(uint8_t tag, NSData *content);
NSData *ls_der_oid(const uint8_t *bytes, size_t n);
/// AlgorithmIdentifier SEQUENCE for `oid`, with NULL parameters when `withNull`.
NSData *ls_alg_seq(const uint8_t *oid, size_t oidLen, BOOL withNull);

/// Whether `der` is a certificate this parser reads, with a subject CN.
bool ls_parse_certificate(NSData *der, ls_cert_info *info);
bool ls_cert_valid_at(const ls_cert_info *ci, NSDate *now);
/// Certificates to embed, ordered like Apple's CMS: the intermediate that issued the leaf, then
/// its root when one is among `candidates`, leaf last. Nil with `error` set when no candidate
/// issued the leaf.
NSArray<NSData *> *_Nullable ls_select_chain(NSData *leafDER, NSArray<NSData *> *candidates, NSDate *now,
                                             NSString *_Nullable *_Nonnull error);

NS_ASSUME_NONNULL_END
