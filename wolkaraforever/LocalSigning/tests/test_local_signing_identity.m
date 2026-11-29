// The Local signing identity store's refusals and the container job's argument and error rules.
//
// usage: test_local_signing_identity <identity.p12> <its password> <leaf.der> <no-eku.der>
//
// Nothing here stores anything: every import path tried is one that refuses before the keychain
// is written, so the run leaves no item behind on the Mac that runs it.

#import <Foundation/Foundation.h>
#import "LSContainerJob.h"
#import "LSContainerSigner.h"
#import "LSSigningIdentity.h"
#import "WolkaraForeverLog.h"

static int failures;
static int checks;
#define CHECK(condition, message) do { checks++; if (!(condition)) { fprintf(stderr, "FAIL: %s\n", message); failures++; } } while (0)

// The app log is the shell's; here a line only has to be accepted.
void WKLogLine(const char *tag, NSString *format, ...) {
    (void)tag;
    (void)format;
}

static void ExpectRefusal(id result, NSError *error, NSErrorDomain domain, NSInteger code, const char *what) {
    char message[256];
    snprintf(message, sizeof message, "%s: refused with %s %ld (got %s %ld)", what, domain.UTF8String, (long)code,
             error.domain.UTF8String ?: "no error", (long)error.code);
    CHECK(!result && [error.domain isEqualToString:domain] && error.code == code && error.localizedDescription.length,
          message);
}

static void CheckArguments(void) {
    NSString *problem = @"stale";
    NSArray *plain = @[@"app", @"--execution-mode=local-signing"];
    CHECK(![LSContainerJob containerNameFromArguments:plain problem:&problem] && !problem,
          "no --sign-container is no name and no problem");
    NSString *name = [LSContainerJob containerNameFromArguments:@[@"app", @"--sign-container=page.unsigned.dylib"] problem:&problem];
    CHECK([name isEqualToString:@"page.unsigned.dylib"] && !problem, "one --sign-container gives its name");
    struct { const char *what; NSArray *arguments; } refused[] = {
        { "a repeated --sign-container", @[@"app", @"--sign-container=a.dylib", @"--sign-container=b.dylib"] },
        { "an empty --sign-container", @[@"app", @"--sign-container="] },
        { "a path", @[@"app", @"--sign-container=../Library/a.dylib"] },
        { "a nested name", @[@"app", @"--sign-container=sub/a.dylib"] },
        { "a hidden name", @[@"app", @"--sign-container=.a.dylib"] },
        { "a parent directory", @[@"app", @"--sign-container=.."] },
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        problem = nil;
        name = [LSContainerJob containerNameFromArguments:refused[i].arguments problem:&problem];
        char message[128];
        snprintf(message, sizeof message, "%s is refused with a problem", refused[i].what);
        CHECK(!name && [problem containsString:LSContainerArgumentPrefix], message);
    }
    NSArray *repeated = @[@"--sign-container=a", @"--sign-container=a"];
    CHECK(![LSContainerJob containerNameFromArguments:repeated problem:NULL],
          "a refusal without a problem pointer still refuses");
    CHECK(LSIsPlainContainerName(@"page-container.unsigned.dylib") && !LSIsPlainContainerName(nil) &&
          !LSIsPlainContainerName(@"") && !LSIsPlainContainerName(@"a/b") && !LSIsPlainContainerName(@".hidden"),
          "a plain container name is a non-empty, visible name without a slash");
}

static void CheckSignerErrors(void) {
    struct { LSContainerSignerError signer; LSContainerJobError job; } map[] = {
        { LSContainerSignerErrorUnreadableInput, LSContainerJobErrorUnreadable },
        { LSContainerSignerErrorMalformedInput, LSContainerJobErrorNotAContainer },
        { LSContainerSignerErrorIdentity, LSContainerJobErrorIdentityUnusable },
        { LSContainerSignerErrorChain, LSContainerJobErrorIdentityUnusable },
        { LSContainerSignerErrorKeyDenied, LSContainerJobErrorCancelled },
        { LSContainerSignerErrorSignature, LSContainerJobErrorSigningFailed },
        { LSContainerSignerErrorWrite, LSContainerJobErrorWriteFailed },
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
        NSError *signer = [NSError errorWithDomain:LSContainerSignerErrorDomain code:map[i].signer
                                          userInfo:@{NSLocalizedDescriptionKey: @"technical detail"}];
        NSError *shown = [LSContainerJob errorForSignerError:signer];
        char message[128];
        snprintf(message, sizeof message, "signer error %ld is shown as job error %ld with its cause kept",
                 (long)map[i].signer, (long)map[i].job);
        CHECK([shown.domain isEqualToString:LSContainerJobErrorDomain] && shown.code == map[i].job &&
              shown.userInfo[NSUnderlyingErrorKey] == signer &&
              ![shown.localizedDescription isEqualToString:@"technical detail"], message);
    }
    NSError *store = [NSError errorWithDomain:LSSigningIdentityErrorDomain code:LSSigningIdentityErrorNoIdentity userInfo:nil];
    CHECK([LSContainerJob errorForSignerError:store] == store, "an identity-store error is shown as it is");
}

static NSError *JobOutcome(NSString *name) {
    __block NSError *outcome = nil;
    __block BOOL done = NO;
    [LSContainerJob signContainerNamed:name executableSHA256:nil completion:^(NSString *written, NSData *cdhash, NSError *error) {
        (void)written;
        (void)cdhash;
        outcome = error;
        done = YES;
    }];
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:10];
    while (!done && [limit timeIntervalSinceNow] > 0)
        [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    return outcome;
}

static void CheckJobRefusals(void) {
    ExpectRefusal(nil, JobOutcome(@"../escape.dylib"), LSContainerJobErrorDomain, LSContainerJobErrorBadName,
                  "signing a path");
    NSString *absent = [NSString stringWithFormat:@"absent-%@.unsigned.dylib", NSUUID.UUID.UUIDString];
    ExpectRefusal(nil, JobOutcome(absent), LSContainerJobErrorDomain, LSContainerJobErrorNoContainer,
                  "signing a container that is not there");
}

static void CheckImportRefusals(NSData *p12, NSString *password, NSData *leaf, NSData *noEKU) {
    NSError *error = nil;
    ExpectRefusal([LSSigningIdentityStore importPKCS12:p12 password:[password stringByAppendingString:@"-wrong"] error:&error],
                  error, LSSigningIdentityErrorDomain, LSSigningIdentityErrorWrongPassword, "a wrong .p12 password");
    error = nil;
    ExpectRefusal([LSSigningIdentityStore importPKCS12:[@"not a pkcs12 file" dataUsingEncoding:NSUTF8StringEncoding]
                                              password:password error:&error],
                  error, LSSigningIdentityErrorDomain, LSSigningIdentityErrorNotAnIdentity, "bytes that are no .p12");

    error = nil;
    ExpectRefusal(LSCheckImportedCertificate(leaf, nil, &error), error, LSSigningIdentityErrorDomain,
                  LSSigningIdentityErrorNoProfile, "a build without a provisioning profile");
    error = nil;
    ExpectRefusal(LSCheckImportedCertificate(leaf, @[], &error), error, LSSigningIdentityErrorDomain,
                  LSSigningIdentityErrorNotInProfile, "a profile with no developer certificates");
    error = nil;
    ExpectRefusal(LSCheckImportedCertificate(leaf, @[noEKU], &error), error, LSSigningIdentityErrorDomain,
                  LSSigningIdentityErrorNotInProfile, "a certificate the profile does not list");
    error = nil;
    ExpectRefusal(LSCheckImportedCertificate(noEKU, @[noEKU], &error), error, LSSigningIdentityErrorDomain,
                  LSSigningIdentityErrorNotCodeSigning, "a certificate that cannot sign code");
    error = nil;
    ExpectRefusal(LSCheckImportedCertificate([NSData dataWithBytes:"junk" length:4], @[leaf], &error), error,
                  LSSigningIdentityErrorDomain, LSSigningIdentityErrorNotCodeSigning, "bytes that are no certificate");
    LSCertificateSummary *accepted = LSCheckImportedCertificate(leaf, @[noEKU, leaf], &error);
    CHECK([accepted.teamIdentifier isEqualToString:@"TESTTEAM01"] && accepted.codeSigning,
          "a code-signing certificate the profile lists is accepted");
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 5) {
            fprintf(stderr, "usage: %s <identity.p12> <password> <leaf.der> <no-eku.der>\n", argv[0]);
            return 2;
        }
        NSData *p12 = [NSData dataWithContentsOfFile:@(argv[1])], *leaf = [NSData dataWithContentsOfFile:@(argv[3])];
        NSData *noEKU = [NSData dataWithContentsOfFile:@(argv[4])];
        CHECK(p12.length && leaf.length && noEKU.length, "the fixtures are readable");
        if (!p12.length || !leaf.length || !noEKU.length) return 1;
        CheckArguments();
        CheckSignerErrors();
        CheckJobRefusals();
        CheckImportRefusals(p12, @(argv[2]), leaf, noEKU);
    }
    if (failures) { fprintf(stderr, "LOCAL-SIGNING-IDENTITY FAIL: %d of %d checks\n", failures, checks); return 1; }
    printf("LOCAL-SIGNING-IDENTITY PASS: %d checks\n", checks);
    return 0;
}
