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
// Outside the keychain only the certificate's fingerprint, Team ID and expiry are kept, in the
// app's defaults: they say an identity exists without a keychain query. The common name shown is
// read from the stored certificate.
//
// An identity is accepted only when its certificate is one of the DeveloperCertificates of the
// provisioning profile this app was installed with. A container signed by any other certificate
// is a library iOS will not let this app map, so taking such an identity would only move the
// failure to the first launch.

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const LSSigningIdentityErrorDomain;

typedef NS_ERROR_ENUM(LSSigningIdentityErrorDomain, LSSigningIdentityError) {
    LSSigningIdentityErrorWrongPassword = 1,
    LSSigningIdentityErrorNotAnIdentity = 2,
    LSSigningIdentityErrorNotCodeSigning = 3,
    LSSigningIdentityErrorNoProfile = 4,
    LSSigningIdentityErrorNotInProfile = 5,
    LSSigningIdentityErrorNoPasscode = 6,
    LSSigningIdentityErrorKeychain = 7,
    LSSigningIdentityErrorNoIdentity = 8,
    LSSigningIdentityErrorNoContainer = 9,
    LSSigningIdentityErrorBadName = 10,
};

/// The stored identity as the settings page shows it.
@interface LSSigningIdentitySummary : NSObject
@property (nonatomic, readonly, copy) NSString *commonName;
@property (nonatomic, readonly, copy) NSString *teamIdentifier;
@property (nonatomic, readonly) NSDate *notAfter;
@property (nonatomic, readonly, copy) NSString *sha1Fingerprint;
@property (nonatomic, readonly, getter=isExpired) BOOL expired;
@end

@interface LSSigningIdentityStore : NSObject

/// Documents/LocalSigning, where containers are read from and written to.
+ (NSString *)containerDirectory;
/// The container the Settings action signs: page-container.unsigned.dylib in that folder.
+ (NSString *)unsignedContainerPath;
/// The signed container the runtime loads: page-container.dylib in that folder.
+ (NSString *)signedContainerPath;

/// The stored identity, or nil. A record whose certificate is no longer in the keychain (a
/// restore onto another device drops ThisDeviceOnly items) is cleared and reads as nil.
+ (nullable LSSigningIdentitySummary *)storedIdentity;

/// Imports the identity from PKCS#12 bytes. A stored identity is replaced only once the new one
/// has passed every check; a keychain failure after that leaves none. Runs on the caller's thread; it does not ask for Face ID.
+ (nullable LSSigningIdentitySummary *)importPKCS12:(NSData *)data password:(NSString *)password
                                              error:(NSError **)error;

/// Deletes the key, the certificates and the record. Removing nothing succeeds.
+ (BOOL)removeIdentity:(NSError **)error;

/// Signs Documents/LocalSigning/<name> into page-container.dylib with the stored identity. Runs
/// on a background queue, because the signing is what shows Face ID and waits for it; the
/// completion arrives on the main queue with the CodeDirectory hash or the error. The outcome
/// is written to the app log either way.
+ (void)signContainerNamed:(NSString *)name
                completion:(nullable void (^)(NSString *_Nullable cdhash, NSError *_Nullable error))completion;

/// The <name> of a `--sign-container=<name>` launch argument: nil without one, and nil with
/// `problem` set when it is given more than once, empty, or anything other than a plain file
/// name inside Documents/LocalSigning.
+ (nullable NSString *)containerNameFromArguments:(NSArray<NSString *> *)arguments
                                          problem:(NSString *_Nullable *_Nullable)problem;

@end

NS_ASSUME_NONNULL_END
