// WolkaraForever Local signing: the code signature itself. It builds the CodeDirectory, the
// designated requirement, the detached CMS over the CodeDirectory, and the superblob that holds
// the three, in the byte layout Apple's own signer produces.

#import "LSBytes.h"

NS_ASSUME_NONNULL_BEGIN

#define LS_SUPERBLOB_HEADER 36 // magic, length, count and three index entries

/// The designated requirement: identifier, Apple generic anchor, the leaf's CN and the WWDR
/// marker extension on the intermediate.
NSData *ls_build_requirements(NSString *ident, NSString *leafCN);
/// The length ls_build_code_directory produces, known before the pages are hashed.
NSUInteger ls_cd_length(NSString *ident, NSString *team, NSUInteger nCodeSlots);
/// CodeDirectory v0x20400 with flags 0 and execSegFlags 0. Special slots: requirements (-2) and a
/// zero Info.plist slot (-1), then one SHA-256 per 16 KiB page.
NSData *ls_build_code_directory(NSString *ident, NSString *team, uint32_t codeLimit,
                                uint64_t execSegBase, uint64_t execSegLimit, NSData *reqHash,
                                NSArray<NSData *> *pageHashes);
/// How many 16 KiB pages `length` bytes span.
NSUInteger ls_page_count(uint64_t length);
/// SHA-256 of every 16 KiB page of `image`, the last one short.
NSArray<NSData *> *ls_page_hashes(NSData *image);
/// The signed attributes' content (the caller wraps it in SET for signing, [0] for the CMS).
NSData *ls_signed_attrs_content(NSData *cdHash32, NSString *signingTime);
NSData *ls_build_cms(NSArray<NSData *> *certDERs, NSData *issuerTLV, NSData *serialTLV,
                     NSData *attrsContent, NSData *signature, BOOL rsaKey);
/// The largest signature a key produces: `size` is the block size in bytes for RSA, the key size
/// in bits for ECDSA.
size_t ls_signature_bound(BOOL rsa, size_t size);
/// CodeDirectory, requirements and CMS in slots 0, 2 and 0x10000.
NSData *ls_build_superblob(NSData *codeDirectory, NSData *requirements, NSData *cms);

NS_ASSUME_NONNULL_END
