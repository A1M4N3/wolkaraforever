// WolkaraForever: the Local signing identity, as a page of its own.
//
// It shows which Apple Development identity is stored (name, Team ID, expiry), imports one from
// a .p12, removes it, and signs Documents/LocalSigning/page-container.unsigned.dylib into the
// container the runtime loads. All storage and signing is LSSigningIdentityStore's; this page
// only asks and shows the answer.

#import <UIKit/UIKit.h>

@interface LSLocalSigningViewController : UIViewController
@end
