// WolkaraForever: the Local signing identity, as a page of its own.
//
// It shows which Apple Development identity is stored (name, Team ID, expiry), imports one from
// a .p12, removes it, and signs Documents/LocalSigning/page-container.unsigned.dylib into the
// container the runtime loads. Storage is LSSigningIdentityStore's and signing LSContainerJob's;
// this page only asks and shows the answer.

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface LSLocalSigningViewController : UIViewController
/// `executableSHA256` names the application whose container is signed (see LSContainerJob); it
/// is called off the main thread and may return nil.
- (instancetype)initWithExecutableSHA256:(nullable NSString *_Nullable (^)(void))executableSHA256 NS_DESIGNATED_INITIALIZER;
- (instancetype)initWithNibName:(nullable NSString *)nibNameOrNil bundle:(nullable NSBundle *)nibBundleOrNil NS_UNAVAILABLE;
- (nullable instancetype)initWithCoder:(NSCoder *)coder NS_UNAVAILABLE;
@end

NS_ASSUME_NONNULL_END
