// WolkaraForever: code-signs a Local signing page container on the device itself.
//
// The container is a loose arm64 MH_DYLIB that the runtime maps as the guest's __TEXT. iOS only
// executes its pages when the signature is one it accepts for a developer-signed library, so the
// shape is fixed rather than configurable:
//   - CodeDirectory v0x20400, SHA-256, 16 KiB pages, flags 0 (no CS_ADHOC, CS_RUNTIME or
//     CS_LINKER_SIGNED), the Team ID taken from the signing certificate's subject OU, and
//     execSegFlags 0 because a library is never the main binary;
//   - special slots: the designated-requirement hash and a zero Info.plist slot, nothing else;
//   - no entitlements blob at all: iOS 27 refuses a library that carries one, even an empty one;
//   - a detached CMS SignedData over the CodeDirectory that embeds the WWDR intermediate, the
//     Apple Root CA when it is among the candidates, and the leaf.
//
// This deliberately mirrors platform/tools/sign_guest_local.m as vendored at upstream 00a8501,
// split into LSMachO, LSDER and LSCodeSignature, instead of sharing its source: that file is an
// upstream command-line tool that exits on failure, and platform/ is never edited here. The two
// cannot drift unnoticed because wolkaraforever/tools/test_local_signing.sh runs the tool's own
// --verify over every container this signer writes.

#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const LSContainerSignerErrorDomain;

typedef NS_ERROR_ENUM(LSContainerSignerErrorDomain, LSContainerSignerError) {
    /// The input file could not be read.
    LSContainerSignerErrorUnreadableInput = 1,
    /// The input is not an unsigned, well-formed thin arm64 dylib with room for a signature.
    LSContainerSignerErrorMalformedInput = 2,
    /// The certificate or key cannot sign code: unparseable, expired, no code-signing EKU, no Team
    /// ID, an invalid identifier, or a key type the CMS here does not support.
    LSContainerSignerErrorIdentity = 3,
    /// No candidate certificate issued the leaf, so the CMS would carry no WWDR intermediate.
    LSContainerSignerErrorChain = 4,
    /// The keychain refused the private key: the user cancelled Face ID or the passcode, or it
    /// could not be asked.
    LSContainerSignerErrorKeyDenied = 5,
    /// The signature itself could not be produced, or did not fit what was reserved for it.
    LSContainerSignerErrorSignature = 6,
    /// The output could not be written; any previous file at the output path is untouched.
    LSContainerSignerErrorWrite = 7,
};

/// The identifier every page container is signed under.
FOUNDATION_EXPORT NSString *const LSPageContainerIdentifier;

/// What the signer reads from a certificate, for showing an identity before it is used.
@interface LSCertificateSummary : NSObject
@property (nonatomic, readonly, copy) NSString *commonName;
/// Subject OU: the Team ID a signature made with this certificate carries. Nil when absent.
@property (nonatomic, readonly, copy, nullable) NSString *teamIdentifier;
@property (nonatomic, readonly) NSDate *notBefore, *notAfter;
@property (nonatomic, readonly, getter=isExpired) BOOL expired;
/// Upper-case hex SHA-1 of the DER, the fingerprint codesign and Xcode show.
@property (nonatomic, readonly, copy) NSString *sha1Fingerprint;
/// Whether extendedKeyUsage lists id-kp-codeSigning.
@property (nonatomic, readonly) BOOL codeSigning;
/// Nil when the DER is not a certificate this parser reads.
+ (nullable instancetype)summaryOfCertificate:(NSData *)der;
@end

/// A signing identity checked once and then used for any number of containers.
@interface LSContainerSigner : NSObject

/// Checks `leafCertificate` (code-signing EKU, valid now, a usable Team ID), picks its chain from
/// `certificates` (DER) and checks that `privateKey` can make the CMS signature. Nothing here
/// uses the key, so nothing here asks for Face ID.
+ (nullable instancetype)signerWithKey:(SecKeyRef)privateKey
                       leafCertificate:(NSData *)leafCertificate
                          certificates:(NSArray<NSData *> *)certificates
                            identifier:(NSString *)identifier
                                 error:(NSError **)error;
- (instancetype)init NS_UNAVAILABLE;

/// The signed container for `container`, which is not changed. With a user-presence access
/// control on the key this is the call that shows Face ID and waits for it, so it must not run
/// on the main thread. `cdhash` receives the SHA-256 CodeDirectory hash.
- (nullable NSData *)signContainer:(NSData *)container
                            cdhash:(NSData *_Nullable *_Nullable)cdhash
                             error:(NSError **)error;
@end

/// Replaces `path` with `data`: a temporary file beside it is written, synced and renamed over it,
/// and the directory is synced, so a reader sees the old file or the new one and never a partial
/// one. A failure leaves whatever was at `path` in place.
BOOL LSWriteFileAtomically(NSData *data, NSString *path, NSError **error);

NS_ASSUME_NONNULL_END
