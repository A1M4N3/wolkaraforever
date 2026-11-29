#import "LSSigningIdentity.h"

#import "LSContainerSigner.h"
#import "../App/WKLocalization.h"
#import "../App/WolkaraForeverLog.h"
#import <Security/Security.h>

NSErrorDomain const LSSigningIdentityErrorDomain = @"LSSigningIdentityErrorDomain";

// Every keychain item of the identity carries this label, so one query finds them all and
// nothing else in the app's keychain (the saved game password, add-on credentials) is touched.
static NSString *const ItemLabel = @"local.wolkaraforever.local-signing";
// The record outside the keychain: fingerprint, Team ID and expiry, never the key or the .p12.
static NSString *const RecordDefaultsKey = @"WolkaraForever.LocalSigning.Identity";
static NSString *const RecordFingerprint = @"fingerprint";
static NSString *const RecordTeam = @"team";
static NSString *const RecordNotAfter = @"notAfter";
static NSString *const ArgumentPrefix = @"--sign-container=";
static NSString *const UnsignedContainerName = @"page-container.unsigned.dylib";
static NSString *const SignedContainerName = @"page-container.dylib";
// Apple's public WWDR G3 intermediate and Apple Root CA, in the app bundle. trustd on iOS does
// not build a chain from an app's keychain, and a .p12 exported from Keychain Access often
// carries the leaf alone, while the CMS signature has to embed the intermediate.
static NSString *const BundledCertificates[] = { @"AppleWWDRCAG3", @"AppleRootCA" };

@interface LSSigningIdentitySummary ()
- (instancetype)initWithCommonName:(NSString *)commonName team:(NSString *)team notAfter:(NSDate *)notAfter
                       fingerprint:(NSString *)fingerprint;
@end

@implementation LSSigningIdentitySummary
- (instancetype)initWithCommonName:(NSString *)commonName team:(NSString *)team notAfter:(NSDate *)notAfter
                       fingerprint:(NSString *)fingerprint {
    if ((self = [super init])) {
        _commonName = [commonName copy];
        _teamIdentifier = [team copy];
        _notAfter = notAfter;
        _sha1Fingerprint = [fingerprint copy];
    }
    return self;
}
- (BOOL)isExpired {
    return [self.notAfter compare:[NSDate date]] == NSOrderedAscending;
}
@end

static NSError *IdentityError(LSSigningIdentityError code, NSString *message) {
    return [NSError errorWithDomain:LSSigningIdentityErrorDomain code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSError *KeychainError(OSStatus status) {
    // No passcode means WhenPasscodeSet items cannot exist at all; that is the user's to fix.
    if (status == errSecNotAvailable || status == errSecAuthFailed)
        return IdentityError(LSSigningIdentityErrorNoPasscode, WKLocalized(@"localSigning.error.noPasscode"));
    return IdentityError(LSSigningIdentityErrorKeychain,
                         WKLocalizedFormat(@"localSigning.error.keychain", (long)status));
}

static NSDictionary *ItemQuery(CFStringRef itemClass) {
    return @{(__bridge id)kSecClass: (__bridge id)itemClass,
             (__bridge id)kSecAttrLabel: ItemLabel,
             (__bridge id)kSecAttrSynchronizable: @NO};
}

static void DeleteItems(void) {
    SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassKey));
    SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassCertificate));
}

// The stored certificates, leaf and chain alike, as DER.
static NSArray<NSData *> *StoredCertificates(void) {
    NSMutableDictionary *query = [ItemQuery(kSecClassCertificate) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) != errSecSuccess || !result) return @[];
    NSArray *items = CFBridgingRelease(result);
    return [items isKindOfClass:NSArray.class] ? items : @[];
}

static LSCertificateSummary *StoredLeaf(NSString *fingerprint) {
    for (NSData *der in StoredCertificates()) {
        LSCertificateSummary *summary = [LSCertificateSummary summaryOfCertificate:der];
        if ([summary.sha1Fingerprint isEqualToString:fingerprint]) return summary;
    }
    return nil;
}

// The certificates this app was installed with. Nil when the build carries no profile, which
// is the simulator's case: there nothing could ever load a developer-signed container.
static NSArray<NSData *> *ProfileDeveloperCertificates(void) {
    NSString *path = [NSBundle.mainBundle pathForResource:@"embedded" ofType:@"mobileprovision"];
    NSData *profile = path ? [NSData dataWithContentsOfFile:path] : nil;
    if (!profile) return nil;
    // The profile is a CMS envelope around an XML plist; the plist is read from between its
    // own markers rather than by decoding the envelope, which iOS offers no public API for.
    NSData *open = [@"<?xml" dataUsingEncoding:NSASCIIStringEncoding];
    NSData *close = [@"</plist>" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange start = [profile rangeOfData:open options:0 range:NSMakeRange(0, profile.length)];
    if (start.location == NSNotFound) return nil;
    NSRange end = [profile rangeOfData:close options:0
                                 range:NSMakeRange(start.location, profile.length - start.location)];
    if (end.location == NSNotFound) return nil;
    NSData *plist = [profile subdataWithRange:NSMakeRange(start.location, NSMaxRange(end) - start.location)];
    NSDictionary *content = [NSPropertyListSerialization propertyListWithData:plist options:0 format:NULL error:NULL];
    NSArray *certificates = [content isKindOfClass:NSDictionary.class] ? content[@"DeveloperCertificates"] : nil;
    return [certificates isKindOfClass:NSArray.class] ? certificates : @[];
}

static NSArray<NSData *> *BundledChain(void) {
    NSMutableArray<NSData *> *certificates = [NSMutableArray array];
    for (size_t i = 0; i < sizeof(BundledCertificates) / sizeof(BundledCertificates[0]); i++) {
        NSString *path = [NSBundle.mainBundle pathForResource:BundledCertificates[i] ofType:@"cer"];
        NSData *der = path ? [NSData dataWithContentsOfFile:path] : nil;
        if (der) [certificates addObject:der];
        else WKLog("local-signing", @"bundled certificate %@.cer is missing from the app", BundledCertificates[i]);
    }
    return certificates;
}

static OSStatus AddItem(NSDictionary *item) {
    return SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}

// The stored identity's keychain reference, matched by fingerprint so an identity some other
// part of the app might add can never be the one that signs.
static SecIdentityRef CopyStoredIdentity(NSString *fingerprint) {
    NSDictionary *query = @{(__bridge id)kSecClass: (__bridge id)kSecClassIdentity,
                            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
                            (__bridge id)kSecReturnRef: @YES};
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) != errSecSuccess || !result) return NULL;
    NSArray *identities = CFBridgingRelease(result);
    for (id each in identities) {
        SecCertificateRef certificate = NULL;
        if (SecIdentityCopyCertificate((__bridge SecIdentityRef)each, &certificate) != errSecSuccess || !certificate)
            continue;
        NSData *der = CFBridgingRelease(SecCertificateCopyData(certificate));
        CFRelease(certificate);
        if ([[LSCertificateSummary summaryOfCertificate:der].sha1Fingerprint isEqualToString:fingerprint])
            return (SecIdentityRef)CFRetain((__bridge CFTypeRef)each);
    }
    return NULL;
}

@implementation LSSigningIdentityStore

+ (NSString *)containerDirectory {
    NSString *documents = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [documents stringByAppendingPathComponent:@"LocalSigning"];
}
+ (NSString *)unsignedContainerPath {
    return [self.containerDirectory stringByAppendingPathComponent:UnsignedContainerName];
}
+ (NSString *)signedContainerPath {
    return [self.containerDirectory stringByAppendingPathComponent:SignedContainerName];
}

+ (LSSigningIdentitySummary *)storedIdentity {
    NSDictionary *record = [NSUserDefaults.standardUserDefaults dictionaryForKey:RecordDefaultsKey];
    NSString *fingerprint = record[RecordFingerprint];
    if (![fingerprint isKindOfClass:NSString.class]) return nil;
    LSCertificateSummary *leaf = StoredLeaf(fingerprint);
    if (!leaf) {
        WKLog("local-signing", @"identity %@ is no longer in the keychain; forgetting its record", fingerprint);
        [NSUserDefaults.standardUserDefaults removeObjectForKey:RecordDefaultsKey];
        return nil;
    }
    return [[LSSigningIdentitySummary alloc] initWithCommonName:leaf.commonName team:leaf.teamIdentifier ?: @""
                                                       notAfter:leaf.notAfter fingerprint:leaf.sha1Fingerprint];
}

+ (LSSigningIdentitySummary *)importPKCS12:(NSData *)data password:(NSString *)password error:(NSError **)error {
    CFArrayRef imported = NULL;
    OSStatus status = SecPKCS12Import((__bridge CFDataRef)data,
        (__bridge CFDictionaryRef)@{(__bridge id)kSecImportExportPassphrase: password ?: @""}, &imported);
    NSArray<NSDictionary *> *items = imported ? CFBridgingRelease(imported) : nil;
    if (status == errSecAuthFailed) {
        if (error) *error = IdentityError(LSSigningIdentityErrorWrongPassword, WKLocalized(@"localSigning.error.wrongPassword"));
        return nil;
    }
    SecIdentityRef identity = status == errSecSuccess && items.count == 1 ?
        (__bridge SecIdentityRef)items.firstObject[(__bridge id)kSecImportItemIdentity] : NULL;
    SecCertificateRef leaf = NULL;
    SecKeyRef key = NULL;
    if (!identity || SecIdentityCopyCertificate(identity, &leaf) != errSecSuccess ||
        SecIdentityCopyPrivateKey(identity, &key) != errSecSuccess) {
        if (leaf) CFRelease(leaf);
        WKLog("local-signing", @"import refused: status=%d identities=%lu", (int)status, (unsigned long)items.count);
        if (error) *error = IdentityError(LSSigningIdentityErrorNotAnIdentity, WKLocalized(@"localSigning.error.notIdentity"));
        return nil;
    }
    id leafRef = CFBridgingRelease(leaf);
    id keyRef = CFBridgingRelease(key);
    NSData *leafDER = CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef)leafRef));
    LSCertificateSummary *summary = [LSCertificateSummary summaryOfCertificate:leafDER];
    if (!summary.codeSigning || !summary.teamIdentifier.length) {
        if (error) *error = IdentityError(LSSigningIdentityErrorNotCodeSigning, WKLocalized(@"localSigning.error.notCodeSigning"));
        return nil;
    }
    NSArray<NSData *> *developerCertificates = ProfileDeveloperCertificates();
    if (!developerCertificates) {
        if (error) *error = IdentityError(LSSigningIdentityErrorNoProfile, WKLocalized(@"localSigning.error.noProfile"));
        return nil;
    }
    if (![developerCertificates containsObject:leafDER]) {
        WKLog("local-signing", @"import refused: %@ is not among the %lu certificates of this app's profile",
              summary.sha1Fingerprint, (unsigned long)developerCertificates.count);
        if (error) *error = IdentityError(LSSigningIdentityErrorNotInProfile, WKLocalized(@"localSigning.error.notInProfile"));
        return nil;
    }

    SecAccessControlRef access = SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                                 kSecAccessControlUserPresence, NULL);
    if (!access) {
        if (error) *error = KeychainError(errSecParam);
        return nil;
    }
    // One identity at a time: the old one goes only after the new one has passed every check.
    DeleteItems();
    NSMutableDictionary *certificate = [ItemQuery(kSecClassCertificate) mutableCopy];
    certificate[(__bridge id)kSecValueRef] = leafRef;
    certificate[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
    NSMutableDictionary *privateKey = [ItemQuery(kSecClassKey) mutableCopy];
    privateKey[(__bridge id)kSecValueRef] = keyRef;
    privateKey[(__bridge id)kSecAttrAccessControl] = (__bridge_transfer id)access;
    status = AddItem(certificate);
    if (status == errSecSuccess) status = AddItem(privateKey);
    if (status != errSecSuccess) {
        DeleteItems();
        [NSUserDefaults.standardUserDefaults removeObjectForKey:RecordDefaultsKey];
        WKLog("local-signing", @"import failed storing the identity status=%d", (int)status);
        if (error) *error = KeychainError(status);
        return nil;
    }
    NSArray *chain = items.firstObject[(__bridge id)kSecImportItemCertChain];
    for (id each in [chain isKindOfClass:NSArray.class] ? chain : @[]) {
        if (CFGetTypeID((__bridge CFTypeRef)each) != SecCertificateGetTypeID()) continue;
        NSData *der = CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef)each));
        if ([der isEqualToData:leafDER]) continue;
        NSMutableDictionary *link = [ItemQuery(kSecClassCertificate) mutableCopy];
        link[(__bridge id)kSecValueRef] = each;
        link[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
        OSStatus linkStatus = AddItem(link);
        // A chain certificate is a convenience: the bundled ones complete the chain without it.
        if (linkStatus != errSecSuccess && linkStatus != errSecDuplicateItem)
            WKLog("local-signing", @"chain certificate not stored status=%d", (int)linkStatus);
    }
    [NSUserDefaults.standardUserDefaults setObject:@{RecordFingerprint: summary.sha1Fingerprint,
                                                     RecordTeam: summary.teamIdentifier,
                                                     RecordNotAfter: summary.notAfter}
                                            forKey:RecordDefaultsKey];
    WKLog("local-signing", @"identity imported: %@ team %@ valid until %@", summary.sha1Fingerprint,
          summary.teamIdentifier, summary.notAfter);
    return [[LSSigningIdentitySummary alloc] initWithCommonName:summary.commonName team:summary.teamIdentifier
                                                       notAfter:summary.notAfter fingerprint:summary.sha1Fingerprint];
}

+ (BOOL)removeIdentity:(NSError **)error {
    OSStatus keyStatus = SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassKey));
    OSStatus certificateStatus = SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassCertificate));
    [NSUserDefaults.standardUserDefaults removeObjectForKey:RecordDefaultsKey];
    WKLog("local-signing", @"identity removed key=%d certificates=%d", (int)keyStatus, (int)certificateStatus);
    for (NSNumber *each in @[@(keyStatus), @(certificateStatus)]) {
        OSStatus status = (OSStatus)each.intValue;
        if (status != errSecSuccess && status != errSecItemNotFound) {
            if (error) *error = KeychainError(status);
            return NO;
        }
    }
    return YES;
}

+ (void)signContainerNamed:(NSString *)name completion:(void (^)(NSString *, NSError *))completion {
    void (^finish)(NSString *, NSError *) = ^(NSString *cdhash, NSError *error) {
        if (error) WKLog("local-signing", @"sign %@ failed: %@ (%@ %ld)", name, error.localizedDescription,
                         error.domain, (long)error.code);
        else WKLog("local-signing", @"signed %@ -> %@ cdhash %@", name, SignedContainerName, cdhash);
        if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(cdhash, error); });
    };
    if (!name.length || [name containsString:@"/"] || [name hasPrefix:@"."]) {
        finish(nil, IdentityError(LSSigningIdentityErrorBadName, WKLocalized(@"localSigning.error.badName")));
        return;
    }
    LSSigningIdentitySummary *identity = [self storedIdentity];
    if (!identity) {
        finish(nil, IdentityError(LSSigningIdentityErrorNoIdentity, WKLocalized(@"localSigning.error.noIdentity")));
        return;
    }
    NSString *input = [self.containerDirectory stringByAppendingPathComponent:name];
    if (![NSFileManager.defaultManager fileExistsAtPath:input]) {
        finish(nil, IdentityError(LSSigningIdentityErrorNoContainer,
                                  WKLocalizedFormat(@"localSigning.error.noContainer", name)));
        return;
    }
    NSString *output = self.signedContainerPath, *fingerprint = identity.sha1Fingerprint;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        SecIdentityRef stored = CopyStoredIdentity(fingerprint);
        if (!stored) {
            finish(nil, IdentityError(LSSigningIdentityErrorNoIdentity, WKLocalized(@"localSigning.error.noIdentity")));
            return;
        }
        NSMutableArray<NSData *> *candidates = [StoredCertificates() mutableCopy];
        [candidates addObjectsFromArray:BundledChain()];
        NSString *cdhash = nil;
        NSError *error = nil;
        BOOL ok = LSSignContainer(input, output, stored, candidates, LSPageContainerIdentifier, &cdhash, &error);
        CFRelease(stored);
        finish(ok ? cdhash : nil, ok ? nil : error);
    });
}

+ (NSString *)containerNameFromArguments:(NSArray<NSString *> *)arguments problem:(NSString **)problem {
    if (problem) *problem = nil;
    NSString *value = nil;
    NSUInteger given = 0;
    for (NSString *argument in arguments) if ([argument hasPrefix:ArgumentPrefix]) {
        given++;
        value = [argument substringFromIndex:ArgumentPrefix.length];
    }
    if (!given) return nil;
    NSString *reason = nil;
    if (given > 1) reason = [NSString stringWithFormat:@"--sign-container given %lu times; pass it at most once",
                             (unsigned long)given];
    else if (!value.length) reason = @"--sign-container needs a file name";
    else if ([value containsString:@"/"] || [value hasPrefix:@"."])
        reason = @"--sign-container takes a file name inside Documents/LocalSigning, not a path";
    if (reason) {
        if (problem) *problem = reason;
        return nil;
    }
    return value;
}

@end
