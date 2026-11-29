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
// The layout is the one platform/tools/sign_guest_local.m produces for a keychain identity; that
// tool is the Mac-side reference and its --verify checks what this file writes. This is the same
// signer as a library: every failure is an NSError, nothing exits, and the input is never changed.
// The output is written to a temporary file in the destination's directory, synced, closed and
// renamed into place, so a reader sees the old container or the new one and never a partial one.

#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const LSContainerSignerErrorDomain;

typedef NS_ERROR_ENUM(LSContainerSignerErrorDomain, LSContainerSignerError) {
    /// The input file could not be read.
    LSContainerSignerErrorUnreadableInput = 1,
    /// The input is not an unsigned, well-formed thin arm64 Mach-O with room for a signature.
    LSContainerSignerErrorMalformedInput = 2,
    /// The certificate or key cannot sign code: unparseable, expired, no code-signing EKU, no Team
    /// ID, or a key type CMS here does not support.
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
/// Upper-case hex SHA-1 of the DER, the fingerprint codesign and Xcode show.
@property (nonatomic, readonly, copy) NSString *sha1Fingerprint;
/// Whether extendedKeyUsage lists id-kp-codeSigning.
@property (nonatomic, readonly) BOOL codeSigning;
/// Nil when the DER is not a certificate this parser reads.
+ (nullable instancetype)summaryOfCertificate:(NSData *)der;
@end

/// Signs the Mach-O at `inputPath` into `outputPath` with `identity`'s private key. The chain is
/// completed from SecTrust's own chain for the leaf and then from `certificates` (DER), which is
/// where the bundled WWDR and Apple Root CA certificates come in: trustd on iOS does not search
/// an app's keychain. With a user-presence access control on the key, this call is what shows
/// Face ID and waits for it, so it must not run on the main thread. `cdhash` receives the
/// lower-case hex SHA-256 CodeDirectory hash.
BOOL LSSignContainer(NSString *inputPath, NSString *outputPath, SecIdentityRef identity,
                     NSArray<NSData *> *certificates, NSString *identifier,
                     NSString *_Nullable *_Nullable cdhash, NSError **error);

/// The same with the key and leaf given directly; `certificates` are the only chain candidates.
BOOL LSSignContainerWithKey(NSString *inputPath, NSString *outputPath, SecKeyRef privateKey,
                            NSData *leafCertificate, NSArray<NSData *> *certificates, NSString *identifier,
                            NSString *_Nullable *_Nullable cdhash, NSError **error);

NS_ASSUME_NONNULL_END
