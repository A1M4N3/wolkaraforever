#import "LSLocalSigningViewController.h"

#import "LSContainerJob.h"
#import "LSSigningIdentity.h"
#import "../App/WKLocalization.h"
#import "../App/WolkaraForeverLog.h"
#import "../App/WolkaraForeverTheme.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@interface LSLocalSigningViewController () <UIDocumentPickerDelegate>
@end

@implementation LSLocalSigningViewController {
    NSString *(^_executableSHA256)(void);
    UILabel *_identityName;
    UILabel *_identityDetail;
    UIButton *_importButton;
    UIButton *_removeButton;
    UILabel *_containerState;
    UIButton *_signButton;
    UILabel *_signResult;
    BOOL _working;
}

- (instancetype)initWithExecutableSHA256:(NSString *(^)(void))executableSHA256 {
    if ((self = [super initWithNibName:nil bundle:nil])) _executableSHA256 = [executableSHA256 copy];
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = WKLocalized(@"localSigning.title").uppercaseString;
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    self.view.backgroundColor = WKInk();
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    UIBarButtonItem *done = [[UIBarButtonItem alloc] initWithTitle:WKLocalized(@"common.done")
        style:UIBarButtonItemStyleDone target:self action:@selector(done)];
    done.tintColor = WKGold();
    done.accessibilityIdentifier = @"localSigning.done";
    self.navigationItem.leftBarButtonItem = done;

    UIScrollView *scroll = [UIScrollView new];
    scroll.accessibilityIdentifier = @"localSigning.scroll";
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];

    UIStackView *rows = [[UIStackView alloc] init];
    rows.axis = UILayoutConstraintAxisVertical;
    rows.spacing = 26;
    rows.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:rows];

    [rows addArrangedSubview:WKNote(WKLocalized(@"localSigning.note"))];

    // --- Identity -----------------------------------------------------------
    [rows addArrangedSubview:WKHeading(WKLocalized(@"localSigning.identity.title"))];
    _identityName = WKLabel(17, UIFontWeightSemibold, UIColor.whiteColor);
    _identityName.accessibilityIdentifier = @"localSigning.identity.name";
    _identityDetail = WKLabel(15, UIFontWeightRegular, WKMuted());
    _identityDetail.accessibilityIdentifier = @"localSigning.identity.detail";
    _importButton = [self row:@"localSigning.import" action:@selector(importIdentity)];
    _removeButton = [self row:@"localSigning.remove" action:@selector(confirmRemove)];
    [rows addArrangedSubview:[self card:@[_identityName, _identityDetail, _importButton, _removeButton]]];
    [rows addArrangedSubview:WKNote(WKLocalized(@"localSigning.identity.message"))];

    // --- Container ----------------------------------------------------------
    [rows addArrangedSubview:WKHeading(WKLocalized(@"localSigning.container.title"))];
    _containerState = WKLabel(15, UIFontWeightRegular, WKMuted());
    _containerState.accessibilityIdentifier = @"localSigning.container.state";
    _signButton = [self row:@"localSigning.sign" action:@selector(signContainer)];
    _signResult = WKLabel(15, UIFontWeightRegular, WKMuted());
    _signResult.accessibilityIdentifier = @"localSigning.container.result";
    _signResult.hidden = YES;
    [rows addArrangedSubview:[self card:@[_containerState, _signButton, _signResult]]];
    [rows addArrangedSubview:WKNote(WKLocalized(@"localSigning.container.message"))];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [rows.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:20],
        [rows.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
        [rows.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:20],
        [rows.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-20],
        [rows.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-40],
    ]];

    [self render];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self render];
}

- (void)done {
    WKDismissPage(self);
}

- (UIButton *)row:(NSString *)identifier action:(SEL)action {
    UIButton *button = WKRowButton(identifier);
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (UIView *)card:(NSArray<UIView *> *)rows {
    UIView *panel = WKCard();
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:rows];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 4;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [panel addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:panel.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:panel.bottomAnchor constant:-12],
        [stack.leadingAnchor constraintEqualToAnchor:panel.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:panel.trailingAnchor constant:-16],
    ]];
    return panel;
}

- (void)setTitle:(NSString *)title color:(UIColor *)color on:(UIButton *)button {
    UIButtonConfiguration *configuration = [button.configuration copy] ?: UIButtonConfiguration.plainButtonConfiguration;
    configuration.title = title;
    configuration.baseForegroundColor = color;
    button.configuration = configuration;
}

- (NSString *)dateText:(NSDate *)date {
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.locale = WKLocalization.shared.locale;
    formatter.dateStyle = NSDateFormatterMediumStyle;
    formatter.timeStyle = NSDateFormatterNoStyle;
    return [formatter stringFromDate:date];
}

- (void)render {
    LSCertificateSummary *identity = [LSSigningIdentityStore storedIdentity];
    if (identity) {
        _identityName.text = identity.commonName;
        _identityDetail.text = WKLocalizedFormat(identity.expired ? @"localSigning.identity.detailExpired"
                                                                  : @"localSigning.identity.detail",
                                                 identity.teamIdentifier ?: @"", [self dateText:identity.notAfter]);
        _identityDetail.textColor = identity.expired ? UIColor.systemRedColor : WKMuted();
    } else {
        _identityName.text = WKLocalized(@"localSigning.identity.none");
        _identityDetail.text = WKLocalized(@"localSigning.identity.noneDetail");
        _identityDetail.textColor = WKMuted();
    }
    [self setTitle:WKLocalized(identity ? @"localSigning.replace" : @"localSigning.import") color:WKGold() on:_importButton];
    [self setTitle:WKLocalized(@"localSigning.remove") color:UIColor.systemRedColor on:_removeButton];
    _removeButton.hidden = identity == nil;

    BOOL container = [NSFileManager.defaultManager fileExistsAtPath:LSContainerJob.unsignedContainerPath];
    _containerState.text = WKLocalized(container ? @"localSigning.container.ready" : @"localSigning.container.missing");
    BOOL canSign = identity && !identity.expired && container && !_working;
    [self setTitle:WKLocalized(_working ? @"localSigning.signing" : @"localSigning.sign")
             color:canSign || _working ? WKGold() : WKMuted() on:_signButton];
    _signButton.enabled = canSign;
    _importButton.enabled = _removeButton.enabled = !_working;
}

- (void)presentMessage:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:WKLocalized(@"common.ok") style:UIAlertActionStyleDefault handler:nil]];
    WKPresentWhenFree(self, ^{ [self presentViewController:alert animated:YES completion:nil]; });
}

#pragma mark Import

- (void)importIdentity {
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypePKCS12] asCopy:YES];
    picker.allowsMultipleSelection = NO;
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (!url) return;
    // The picker hands over a copy inside this app. It is read once and deleted at once, so the
    // .p12 exists here only in memory, and only until the password has been tried.
    NSData *data = [NSData dataWithContentsOfURL:url];
    [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
    if (!data.length) {
        [self presentMessage:WKLocalized(@"localSigning.import.failed") message:WKLocalized(@"localSigning.error.unreadable")];
        return;
    }
    [self askPasswordFor:data];
}

- (void)askPasswordFor:(NSData *)data {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:WKLocalized(@"localSigning.password.title")
        message:WKLocalized(@"localSigning.password.message") preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.secureTextEntry = YES;
        field.textContentType = UITextContentTypePassword;
        field.accessibilityIdentifier = @"localSigning.password";
    }];
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:WKLocalized(@"common.cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:WKLocalized(@"localSigning.password.import") style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        (void)action;
        NSString *password = weakAlert.textFields.firstObject.text ?: @"";
        weakAlert.textFields.firstObject.text = @"";
        [self importData:data password:password];
    }]];
    WKPresentWhenFree(self, ^{ [self presentViewController:alert animated:YES completion:nil]; });
}

- (void)importData:(NSData *)data password:(NSString *)password {
    _working = YES;
    [self render];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        LSCertificateSummary *identity = [LSSigningIdentityStore importPKCS12:data password:password error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_working = NO;
            [self render];
            if (!identity) [self presentMessage:WKLocalized(@"localSigning.import.failed") message:error.localizedDescription];
        });
    });
}

#pragma mark Remove

- (void)confirmRemove {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:WKLocalized(@"localSigning.remove.title")
        message:WKLocalized(@"localSigning.remove.message") preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:WKLocalized(@"common.cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:WKLocalized(@"localSigning.remove") style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
        (void)action;
        NSError *error = nil;
        if (![LSSigningIdentityStore removeIdentity:&error])
            [self presentMessage:WKLocalized(@"localSigning.remove.failed") message:error.localizedDescription];
        [self render];
    }]];
    WKPresentWhenFree(self, ^{ [self presentViewController:alert animated:YES completion:nil]; });
}

#pragma mark Sign

- (void)signContainer {
    _working = YES;
    _signResult.hidden = YES;
    [self render];
    NSString *name = LSContainerJob.unsignedContainerPath.lastPathComponent;
    [LSContainerJob signContainerNamed:name executableSHA256:_executableSHA256
                            completion:^(NSString *written, NSData *cdhash, NSError *error) {
        self->_working = NO;
        self->_signResult.hidden = NO;
        if (written) {
            NSMutableString *prefix = [NSMutableString string];
            const uint8_t *bytes = cdhash.bytes;
            for (NSUInteger i = 0; i < MIN((NSUInteger)8, cdhash.length); i++) [prefix appendFormat:@"%02x", bytes[i]];
            self->_signResult.text = WKLocalizedFormat(@"localSigning.signed", written, prefix);
            self->_signResult.textColor = WKGold();
        } else {
            self->_signResult.text = WKLocalizedFormat(@"localSigning.notSigned", error.localizedDescription ?: @"");
            self->_signResult.textColor = UIColor.systemRedColor;
        }
        [self render];
    }];
}

@end
