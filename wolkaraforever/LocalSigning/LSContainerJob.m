#import "LSContainerJob.h"

#import "LSContainerSigner.h"
#import "LSSigningIdentity.h"
#import "../App/ExecutionMode.h"
#import "../App/WKLocalization.h"
#import "../App/WolkaraForeverLog.h"

NSString *const LSContainerArgumentPrefix = @"--sign-container=";
NSErrorDomain const LSContainerJobErrorDomain = @"LSContainerJobErrorDomain";

static NSString *const UnsignedContainerName = @"page-container.unsigned.dylib";

BOOL LSIsPlainContainerName(NSString *name) {
    return [name isKindOfClass:NSString.class] && name.length && ![name containsString:@"/"] && ![name hasPrefix:@"."];
}

static NSError *JobError(LSContainerJobError code, NSString *message, NSError *underlying) {
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithObject:message forKey:NSLocalizedDescriptionKey];
    if (underlying) info[NSUnderlyingErrorKey] = underlying;
    return [NSError errorWithDomain:LSContainerJobErrorDomain code:code userInfo:info];
}

static NSString *Hex(NSData *data) {
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
    const uint8_t *bytes = data.bytes;
    for (NSUInteger i = 0; i < data.length; i++) [hex appendFormat:@"%02x", bytes[i]];
    return hex;
}

@implementation LSContainerJob

+ (NSString *)containerDirectory {
    return TKLocalSigningContainerPath(NSHomeDirectory()).stringByDeletingLastPathComponent;
}

+ (NSString *)unsignedContainerPath {
    return [self.containerDirectory stringByAppendingPathComponent:UnsignedContainerName];
}

+ (NSString *)containerNameFromArguments:(NSArray<NSString *> *)arguments problem:(NSString **)problem {
    if (problem) *problem = nil;
    NSString *value = nil;
    NSUInteger given = 0;
    for (NSString *argument in arguments) if ([argument hasPrefix:LSContainerArgumentPrefix]) {
        given++;
        value = [argument substringFromIndex:LSContainerArgumentPrefix.length];
    }
    if (!given) return nil;
    NSString *reason = nil;
    if (given > 1) reason = [NSString stringWithFormat:@"%@ given %lu times; pass it at most once",
                             LSContainerArgumentPrefix, (unsigned long)given];
    else if (!LSIsPlainContainerName(value))
        reason = [NSString stringWithFormat:@"%@ takes a file name inside Documents/LocalSigning, not \"%@\"",
                  LSContainerArgumentPrefix, value];
    if (reason) {
        if (problem) *problem = reason;
        return nil;
    }
    return value;
}

+ (NSError *)errorForSignerError:(NSError *)error {
    if (![error.domain isEqualToString:LSContainerSignerErrorDomain]) return error;
    switch ((LSContainerSignerError)error.code) {
    case LSContainerSignerErrorUnreadableInput:
        return JobError(LSContainerJobErrorUnreadable, WKLocalized(@"localSigning.error.unreadableContainer"), error);
    case LSContainerSignerErrorMalformedInput:
        return JobError(LSContainerJobErrorNotAContainer, WKLocalized(@"localSigning.error.notContainer"), error);
    case LSContainerSignerErrorIdentity:
    case LSContainerSignerErrorChain:
        return JobError(LSContainerJobErrorIdentityUnusable, WKLocalized(@"localSigning.error.identityUnusable"), error);
    case LSContainerSignerErrorKeyDenied:
        return JobError(LSContainerJobErrorCancelled, WKLocalized(@"localSigning.error.keyDenied"), error);
    case LSContainerSignerErrorSignature:
        return JobError(LSContainerJobErrorSigningFailed, WKLocalized(@"localSigning.error.signingFailed"), error);
    case LSContainerSignerErrorWrite:
        return JobError(LSContainerJobErrorWriteFailed, WKLocalized(@"localSigning.error.writeFailed"), error);
    }
    return JobError(LSContainerJobErrorSigningFailed, WKLocalized(@"localSigning.error.signingFailed"), error);
}

+ (void)signContainerNamed:(NSString *)name executableSHA256:(NSString *(^)(void))executableSHA256
                completion:(void (^)(NSString *, NSData *, NSError *))completion {
    void (^finish)(NSString *, NSData *, NSError *) = ^(NSString *written, NSData *cdhash, NSError *error) {
        NSError *cause = error.userInfo[NSUnderlyingErrorKey];
        if (error) WKLog("local-signing", @"sign %@ failed: %@ (%@)", name, error.localizedDescription,
                         cause.localizedDescription ?: @"no further detail");
        else WKLog("local-signing", @"signed %@ -> %@ cdhash %@", name, written, Hex(cdhash));
        if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(written, cdhash, error); });
    };
    if (!LSIsPlainContainerName(name)) {
        finish(nil, nil, JobError(LSContainerJobErrorBadName, WKLocalized(@"localSigning.error.badName"), nil));
        return;
    }
    NSString *directory = self.containerDirectory, *input = [directory stringByAppendingPathComponent:name];
    if (![NSFileManager.defaultManager fileExistsAtPath:input]) {
        finish(nil, nil, JobError(LSContainerJobErrorNoContainer, WKLocalizedFormat(@"localSigning.error.noContainer", name), nil));
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        LSContainerSigner *signer = [LSSigningIdentityStore signerForStoredIdentity:&error];
        if (!signer) {
            finish(nil, nil, [self errorForSignerError:error]);
            return;
        }
        NSData *container = [NSData dataWithContentsOfFile:input options:NSDataReadingMappedIfSafe error:&error];
        if (!container) {
            finish(nil, nil, JobError(LSContainerJobErrorUnreadable, WKLocalized(@"localSigning.error.unreadableContainer"), error));
            return;
        }
        NSData *cdhash = nil;
        NSData *signedContainer = [signer signContainer:container cdhash:&cdhash error:&error];
        NSString *output = TKLocalSigningFindContainer(NSHomeDirectory(), executableSHA256 ? executableSHA256() : nil);
        if (!output) output = TKLocalSigningContainerPath(NSHomeDirectory());
        if (!signedContainer || !LSWriteFileAtomically(signedContainer, output, &error)) {
            finish(nil, nil, [self errorForSignerError:error]);
            return;
        }
        finish(output.lastPathComponent, cdhash, nil);
    });
}

@end
