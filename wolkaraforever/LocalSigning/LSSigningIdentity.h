// WolkaraForever: the Apple Development identity Local signing signs page containers with.
//
// One identity at most, imported from a .p12 the user picks. The private key goes into this
// app's own keychain under kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly with a user-presence
// access control, so it never syncs, never leaves the device, is unusable while the device is
// locked, and every signing asks for Face ID, Touch ID or the passcode once. The certificate and
// any chain certificates from the .p12 sit beside it with the same accessibility and no access
// control, so showing who the identity is never asks for anything. The .p12 bytes and its
// password are used for the import and then dropped; neither is written anywhere.
//
// Outside the keychain only the certificate's SHA-1 fingerprint is kept, in the app's defaults:
// it names which keychain certificate is the identity. Everything shown is read from that
// certificate.
//
// An identity is accepted only when its certificate is one of the DeveloperCertificates of the
// provisioning profile this app was installed with. A container signed by any other certificate
// is a library iOS will not let this app map, so taking such an identity would only move the
// failure to the first launch.

#import <Foundation/Foundation.h>
#import "LSContainerSigner.h"

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const LSSigningIdentityErrorDomain;

/// Every error carries a localized description that can be shown as it is.
typedef NS_ERROR_ENUM(LSSigningIdentityErrorDomain, LSSigningIdentityError) {
    LSSigningIdentityErrorWrongPassword = 1,
    LSSigningIdentityErrorNotAnIdentity = 2,
    LSSigningIdentityErrorNotCodeSigning = 3,
    LSSigningIdentityErrorNoProfile = 4,
    LSSigningIdentityErrorNotInProfile = 5,
    LSSigningIdentityErrorNoPasscode = 6,
    LSSigningIdentityErrorKeychain = 7,
    LSSigningIdentityErrorNoIdentity = 8,
};

/// The checks an imported certificate must pass before anything is stored: it signs code, it
/// carries a Team ID, and it is among `developerCertificates` (DER), the profile's list, which is
/// nil when this build carries no profile.
LSCertificateSummary *_Nullable LSCheckImportedCertificate(NSData *leafCertificate,
                                                           NSArray<NSData *> *_Nullable developerCertificates,
                                                           NSError **error);

@interface LSSigningIdentityStore : NSObject

/// The stored identity's certificate, or nil. A record whose certificate is gone from the
/// keychain (a restore onto another device drops ThisDeviceOnly items) is forgotten; a keychain
/// that cannot be read right now reads as nil and forgets nothing.
+ (nullable LSCertificateSummary *)storedIdentity;

/// Imports the identity from PKCS#12 bytes. The new identity is stored beside the old one, and
/// the old one is deleted only once the new one is in place, so a failure keeps the old one.
/// Runs on the caller's thread; it does not ask for Face ID.
+ (nullable LSCertificateSummary *)importPKCS12:(NSData *)data password:(NSString *)password
                                          error:(NSError **)error;

/// Deletes the key, the certificates and the record. Removing nothing succeeds.
+ (BOOL)removeIdentity:(NSError **)error;

/// A signer for the stored identity, its chain completed from the stored chain certificates and
/// the bundled Apple WWDR G3 and Apple Root CA. Creating it does not use the key.
+ (nullable LSContainerSigner *)signerForStoredIdentity:(NSError **)error;

@end

NS_ASSUME_NONNULL_END
