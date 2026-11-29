#import "LSSigningIdentity.h"

#import "../App/WKLocalization.h"
#import "../App/WolkaraForeverLog.h"
#import <Security/Security.h>

NSErrorDomain const LSSigningIdentityErrorDomain = @"LSSigningIdentityErrorDomain";

// Every keychain item of the identity carries this label, so one query finds them all and
// nothing else in the app's keychain (the saved game password, add-on credentials) is touched.
static NSString *const ItemLabel = @"local.wolkaraforever.local-signing";
static NSString *const FingerprintDefaultsKey = @"WolkaraForever.LocalSigning.Identity";
// Apple's public WWDR G3 intermediate and Apple Root CA, in the app bundle. trustd on iOS does
// not build a chain from an app's keychain, and a .p12 exported from Keychain Access often
// carries the leaf alone, while the CMS signature has to embed the intermediate.
static NSString *const BundledCertificates[] = { @"AppleWWDRCAG3", @"AppleRootCA" };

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

// The stored certificates, leaf and chain alike, as DER.
static OSStatus StoredCertificates(NSArray<NSData *> **certificates) {
    *certificates = @[];
    NSMutableDictionary *query = [ItemQuery(kSecClassCertificate) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    NSArray *items = result ? CFBridgingRelease(result) : nil;
    if (status == errSecSuccess && [items isKindOfClass:NSArray.class]) *certificates = items;
    return status;
}

// A keychain item as its class and persistent reference, which is how an exact item is deleted
// again without touching another one under the same label.
static NSArray<NSDictionary *> *ItemsUnderLabel(void) {
    NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
    for (id itemClass in @[(__bridge id)kSecClassKey, (__bridge id)kSecClassCertificate]) {
        NSMutableDictionary *query = [ItemQuery((__bridge CFStringRef)itemClass) mutableCopy];
        query[(__bridge id)kSecReturnPersistentRef] = @YES;
        query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
        CFTypeRef result = NULL;
        if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) != errSecSuccess || !result) continue;
        for (NSData *reference in (NSArray *)CFBridgingRelease(result))
            [items addObject:@{(__bridge id)kSecClass: itemClass, (__bridge id)kSecValuePersistentRef: reference}];
    }
    return items;
}

static void DeleteItems(NSArray<NSDictionary *> *items) {
    for (NSDictionary *item in items) SecItemDelete((__bridge CFDictionaryRef)item);
}

// Adds `value` under the label and returns it as ItemsUnderLabel describes it.
static OSStatus AddItem(CFStringRef itemClass, id value, NSDictionary *protection, NSDictionary **added) {
    NSMutableDictionary *item = [ItemQuery(itemClass) mutableCopy];
    [item addEntriesFromDictionary:protection];
    item[(__bridge id)kSecValueRef] = value;
    item[(__bridge id)kSecReturnPersistentRef] = @YES;
    CFTypeRef reference = NULL;
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)item, &reference);
    NSData *persistent = reference ? CFBridgingRelease(reference) : nil;
    if (added) *added = persistent ? @{(__bridge id)kSecClass: (__bridge id)itemClass,
                                       (__bridge id)kSecValuePersistentRef: persistent} : nil;
    return status;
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
    if (start.location == NSNotFound) return @[];
    NSRange end = [profile rangeOfData:close options:0
                                 range:NSMakeRange(start.location, profile.length - start.location)];
    if (end.location == NSNotFound) return @[];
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

// The stored identity, matched by fingerprint so an identity some other part of the app might
// add can never be the one that signs.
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

LSCertificateSummary *LSCheckImportedCertificate(NSData *leafDER, NSArray<NSData *> *developerCertificates,
                                                 NSError **error) {
    LSCertificateSummary *summary = [LSCertificateSummary summaryOfCertificate:leafDER];
    NSError *refusal = nil;
    if (!summary.codeSigning || !summary.teamIdentifier.length)
        refusal = IdentityError(LSSigningIdentityErrorNotCodeSigning, WKLocalized(@"localSigning.error.notCodeSigning"));
    else if (!developerCertificates)
        refusal = IdentityError(LSSigningIdentityErrorNoProfile, WKLocalized(@"localSigning.error.noProfile"));
    else if (![developerCertificates containsObject:leafDER]) {
        WKLog("local-signing", @"import refused: %@ is not among the %lu certificates of this app's profile",
              summary.sha1Fingerprint, (unsigned long)developerCertificates.count);
        refusal = IdentityError(LSSigningIdentityErrorNotInProfile, WKLocalized(@"localSigning.error.notInProfile"));
    }
    if (refusal) {
        if (error) *error = refusal;
        return nil;
    }
    return summary;
}

@implementation LSSigningIdentityStore

+ (LSCertificateSummary *)storedIdentity {
    NSString *fingerprint = [NSUserDefaults.standardUserDefaults stringForKey:FingerprintDefaultsKey];
    if (!fingerprint) return nil;
    NSArray<NSData *> *certificates = nil;
    OSStatus status = StoredCertificates(&certificates);
    if (status != errSecSuccess && status != errSecItemNotFound) {
        WKLog("local-signing", @"identity %@ cannot be read from the keychain now (status %d)", fingerprint, (int)status);
        return nil;
    }
    for (NSData *der in certificates) {
        LSCertificateSummary *summary = [LSCertificateSummary summaryOfCertificate:der];
        if ([summary.sha1Fingerprint isEqualToString:fingerprint]) return summary;
    }
    WKLog("local-signing", @"identity %@ is no longer in the keychain; forgetting it", fingerprint);
    [NSUserDefaults.standardUserDefaults removeObjectForKey:FingerprintDefaultsKey];
    return nil;
}

+ (LSCertificateSummary *)importPKCS12:(NSData *)data password:(NSString *)password error:(NSError **)error {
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
    id leafRef = CFBridgingRelease(leaf), keyRef = CFBridgingRelease(key);
    NSData *leafDER = CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef)leafRef));
    LSCertificateSummary *summary = LSCheckImportedCertificate(leafDER, ProfileDeveloperCertificates(), error);
    if (!summary) return nil;
    LSCertificateSummary *stored = [self storedIdentity];
    if ([stored.sha1Fingerprint isEqualToString:summary.sha1Fingerprint]) return stored;

    id access = CFBridgingRelease(SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                                  kSecAccessControlUserPresence, NULL));
    if (!access) {
        if (error) *error = KeychainError(errSecParam);
        return nil;
    }
    NSDictionary *accessible = @{(__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly};
    NSArray<NSDictionary *> *previous = ItemsUnderLabel();
    NSMutableArray<NSDictionary *> *added = [NSMutableArray array];
    NSDictionary *item = nil;
    status = AddItem(kSecClassCertificate, leafRef, accessible, &item);
    if (item) [added addObject:item];
    if (status == errSecSuccess) {
        item = nil;
        status = AddItem(kSecClassKey, keyRef, @{(__bridge id)kSecAttrAccessControl: access}, &item);
        if (item) [added addObject:item];
    }
    if (status != errSecSuccess) {
        DeleteItems(added);
        WKLog("local-signing", @"import failed storing the identity status=%d; the previous one is kept", (int)status);
        if (error) *error = KeychainError(status);
        return nil;
    }
    DeleteItems(previous);
    [NSUserDefaults.standardUserDefaults setObject:summary.sha1Fingerprint forKey:FingerprintDefaultsKey];
    NSArray *chain = items.firstObject[(__bridge id)kSecImportItemCertChain];
    for (id each in [chain isKindOfClass:NSArray.class] ? chain : @[]) {
        if (CFGetTypeID((__bridge CFTypeRef)each) != SecCertificateGetTypeID()) continue;
        NSData *der = CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef)each));
        if ([der isEqualToData:leafDER]) continue;
        OSStatus linkStatus = AddItem(kSecClassCertificate, each, accessible, NULL);
        // A chain certificate is a convenience: the bundled ones complete the chain without it.
        if (linkStatus != errSecSuccess && linkStatus != errSecDuplicateItem)
            WKLog("local-signing", @"chain certificate not stored status=%d", (int)linkStatus);
    }
    WKLog("local-signing", @"identity imported: %@ team %@ valid until %@", summary.sha1Fingerprint,
          summary.teamIdentifier, summary.notAfter);
    return summary;
}

+ (BOOL)removeIdentity:(NSError **)error {
    OSStatus keyStatus = SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassKey));
    OSStatus certificateStatus = SecItemDelete((__bridge CFDictionaryRef)ItemQuery(kSecClassCertificate));
    [NSUserDefaults.standardUserDefaults removeObjectForKey:FingerprintDefaultsKey];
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

+ (LSContainerSigner *)signerForStoredIdentity:(NSError **)error {
    LSCertificateSummary *summary = [self storedIdentity];
    SecIdentityRef identity = summary ? CopyStoredIdentity(summary.sha1Fingerprint) : NULL;
    SecCertificateRef leaf = NULL;
    SecKeyRef key = NULL;
    if (!identity || SecIdentityCopyCertificate(identity, &leaf) != errSecSuccess ||
        SecIdentityCopyPrivateKey(identity, &key) != errSecSuccess) {
        if (identity) CFRelease(identity);
        if (leaf) CFRelease(leaf);
        if (error) *error = IdentityError(LSSigningIdentityErrorNoIdentity, WKLocalized(@"localSigning.error.noIdentity"));
        return nil;
    }
    CFRelease(identity);
    NSData *leafDER = CFBridgingRelease(SecCertificateCopyData(leaf));
    CFRelease(leaf);
    NSArray<NSData *> *stored = nil;
    StoredCertificates(&stored);
    LSContainerSigner *signer = [LSContainerSigner signerWithKey:key leafCertificate:leafDER
                                                    certificates:[stored arrayByAddingObjectsFromArray:BundledChain()]
                                                      identifier:LSPageContainerIdentifier error:error];
    CFRelease(key);
    return signer;
}

@end
