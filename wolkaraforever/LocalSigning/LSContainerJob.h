// WolkaraForever: one signing of a page container in Documents/LocalSigning, from the file the
// user put there to the container the runtime loads.
//
// The output is the file the runtime would pick for the application (see
// TKLocalSigningFindContainer): that executable's own <sha256>.dylib when one is there, because
// it is preferred over everything else, and otherwise page-container.dylib. Writing
// page-container.dylib beside an own container would leave the new signature unused.

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The launch argument that signs a container: --sign-container=<name>.
FOUNDATION_EXPORT NSString *const LSContainerArgumentPrefix;

FOUNDATION_EXPORT NSErrorDomain const LSContainerJobErrorDomain;

/// Every error the job reports carries a localized description that can be shown as it is. The
/// signer's own error, when there is one, is the NSUnderlyingErrorKey.
typedef NS_ERROR_ENUM(LSContainerJobErrorDomain, LSContainerJobError) {
    LSContainerJobErrorBadName = 1,
    LSContainerJobErrorNoContainer = 2,
    LSContainerJobErrorUnreadable = 3,
    LSContainerJobErrorNotAContainer = 4,
    LSContainerJobErrorIdentityUnusable = 5,
    LSContainerJobErrorCancelled = 6,
    LSContainerJobErrorSigningFailed = 7,
    LSContainerJobErrorWriteFailed = 8,
};

/// Whether `name` is a plain file name inside Documents/LocalSigning: not empty, no "/", and
/// not hidden (which also rules out "." and "..").
BOOL LSIsPlainContainerName(NSString *_Nullable name);

@interface LSContainerJob : NSObject

/// Documents/LocalSigning, where containers are read from and written to.
+ (NSString *)containerDirectory;
/// The container the Settings action signs: page-container.unsigned.dylib in that folder.
+ (NSString *)unsignedContainerPath;

/// The <name> of a --sign-container=<name> launch argument: nil without one, and nil with
/// `problem` set when it is given more than once or is not a plain file name.
+ (nullable NSString *)containerNameFromArguments:(NSArray<NSString *> *)arguments
                                          problem:(NSString *_Nullable *_Nullable)problem;

/// The error to show for a failure of the signer itself.
+ (NSError *)errorForSignerError:(NSError *)signerError;

/// Signs Documents/LocalSigning/<name> with the stored identity on a background queue, where
/// `executableSHA256` is also called; it may return nil when no application is known. The signing
/// shows Face ID and waits for it. The completion arrives on the main queue with the name of the
/// file written and its CodeDirectory hash, or the error; the outcome is logged either way.
+ (void)signContainerNamed:(NSString *)name
          executableSHA256:(nullable NSString *_Nullable (^)(void))executableSHA256
                completion:(nullable void (^)(NSString *_Nullable written, NSData *_Nullable cdhash,
                                              NSError *_Nullable error))completion;
@end

NS_ASSUME_NONNULL_END
