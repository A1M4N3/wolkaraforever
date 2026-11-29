#import "LSContainerSigner.h"

#import "LSBytes.h"
#import "LSCodeSignature.h"
#import "LSDER.h"
#import "LSMachO.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

NSErrorDomain const LSContainerSignerErrorDomain = @"LSContainerSignerErrorDomain";
NSString *const LSPageContainerIdentifier = @"tolkara.page-container";

@implementation LSCertificateSummary
+ (instancetype)summaryOfCertificate:(NSData *)der {
    ls_cert_info info;
    if (![der isKindOfClass:NSData.class] || !ls_parse_certificate(der, &info)) return nil;
    LSCertificateSummary *summary = [self new];
    summary->_commonName = [info.subjectCN copy];
    summary->_teamIdentifier = [info.subjectOU copy];
    summary->_notBefore = info.notBefore;
    summary->_notAfter = info.notAfter;
    summary->_sha1Fingerprint = ls_hex(ls_sha1(der)).uppercaseString;
    summary->_codeSigning = info.codeSigning;
    return summary;
}
- (BOOL)isExpired {
    return [self.notAfter compare:[NSDate date]] == NSOrderedAscending;
}
@end

// Where the signature goes and how much room it gets. datasize is part of the hashed load
// commands, so it cannot depend on the actual (for ECDSA, variable) signature length: room is
// reserved for the largest signature the key can produce, and the superblob, whose own length
// field carries the real size, is zero-padded to it.
typedef struct {
    uint32_t sigOff;
    uint32_t datasize;
    NSUInteger cdLength;
    NSUInteger cmsReserve;
} ls_layout;

static bool ls_key_access_denied(NSError *e) {
    return [e.domain isEqual:NSOSStatusErrorDomain] &&
           (e.code == errSecUserCanceled || e.code == errSecAuthFailed || e.code == errSecInteractionNotAllowed);
}

@implementation LSContainerSigner {
    id _key;
    BOOL _rsa;
    size_t _signatureBound;
    NSArray<NSData *> *_chain; // intermediate, root when known, leaf last
    NSString *_identifier;
    NSString *_commonName;
    NSString *_team;
    NSData *_issuer;
    NSData *_serial;
}

+ (instancetype)signerWithKey:(SecKeyRef)privateKey leafCertificate:(NSData *)leafDER
                 certificates:(NSArray<NSData *> *)certificates identifier:(NSString *)identifier
                        error:(NSError **)error {
    if (!ls_valid_identifier(identifier)) {
        ls_fail(error, LSContainerSignerErrorIdentity,
                @"invalid identifier '%@': need 1-%d characters from [A-Za-z0-9._-] starting with a letter or digit",
                ls_escape(identifier, LS_MAX_SHOWN), LS_MAX_IDENT);
        return nil;
    }
    NSDate *now = [NSDate date];
    ls_cert_info leaf;
    NSString *problem = nil;
    if (!privateKey || !ls_parse_certificate(leafDER, &leaf))
        problem = @"the signing certificate cannot be read";
    else if (!leaf.codeSigning)
        problem = [NSString stringWithFormat:@"'%@' is not a code-signing certificate", ls_escape(leaf.subjectCN, LS_MAX_SHOWN)];
    else if (!ls_cert_valid_at(&leaf, now))
        problem = [NSString stringWithFormat:@"'%@' is not valid now (valid %@ to %@)", ls_escape(leaf.subjectCN, LS_MAX_SHOWN),
                   ls_utc_string(leaf.notBefore, @"yyyy-MM-dd"), ls_utc_string(leaf.notAfter, @"yyyy-MM-dd")];
    else if (!leaf.subjectOU || !ls_valid_identifier(leaf.subjectOU))
        problem = [NSString stringWithFormat:@"'%@' carries no usable Team ID (subject OU)", ls_escape(leaf.subjectCN, LS_MAX_SHOWN)];
    if (problem) {
        ls_fail(error, LSContainerSignerErrorIdentity, @"%@", problem);
        return nil;
    }
    NSArray<NSData *> *chain = ls_select_chain(leafDER, certificates, now, &problem);
    if (!chain) {
        ls_fail(error, LSContainerSignerErrorChain, @"%@", problem);
        return nil;
    }
    LSContainerSigner *signer = [super new];
    signer->_key = (__bridge id)privateKey;
    signer->_chain = chain;
    signer->_identifier = [identifier copy];
    signer->_commonName = leaf.subjectCN;
    signer->_team = leaf.subjectOU;
    signer->_issuer = leaf.issuerTLV;
    signer->_serial = leaf.serialTLV;
    return [signer checkKey:error] ? signer : nil;
}

- (BOOL)checkKey:(NSError **)error {
    SecKeyRef key = (__bridge SecKeyRef)_key;
    NSDictionary *attributes = CFBridgingRelease(SecKeyCopyAttributes(key));
    id type = attributes[(__bridge id)kSecAttrKeyType];
    _rsa = [type isEqual:(__bridge id)kSecAttrKeyTypeRSA];
    if (!_rsa && ![type isEqual:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom])
        return ls_fail(error, LSContainerSignerErrorIdentity, @"unsupported signing key type %@", type);
    if (!SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign, self.algorithm))
        return ls_fail(error, LSContainerSignerErrorIdentity, @"private key does not support the required signature algorithm");
    _signatureBound = ls_signature_bound(_rsa, _rsa ? SecKeyGetBlockSize(key)
                                                    : (size_t)[attributes[(__bridge id)kSecAttrKeySizeInBits] integerValue]);
    if (!_signatureBound)
        return ls_fail(error, LSContainerSignerErrorIdentity, @"cannot determine the signature size of the signing key");
    return YES;
}

- (SecKeyAlgorithm)algorithm {
    return _rsa ? kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256 : kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
}

- (NSData *)signContainer:(NSData *)container cdhash:(NSData **)cdhashOut error:(NSError **)error {
    if (cdhashOut) *cdhashOut = nil;
    ls_buf input = ls_buf_from_data(container);
    ls_macho m;
    if (!ls_macho_parse(input, &m, error) || !ls_macho_check_signature_room(input, &m, error)) return nil;
    NSString *signingTime = ls_utc_string([NSDate date], @"yyMMddHHmmss'Z'");
    NSData *requirements = ls_build_requirements(_identifier, _commonName);
    ls_layout layout;
    if (![self layout:&layout forLength:container.length requirements:requirements signingTime:signingTime error:error])
        return nil;
    NSMutableData *image = ls_macho_stamp_signature(container, &m, layout.sigOff, layout.datasize, error);
    if (!image) return nil;
    NSData *cd = ls_build_code_directory(_identifier, _team, layout.sigOff, m.textFileoff, m.textFilesize,
                                         ls_sha256(requirements), ls_page_hashes(image));
    if (cd.length != layout.cdLength) {
        ls_fail(error, LSContainerSignerErrorSignature, @"CodeDirectory length mismatch (internal error)");
        return nil;
    }
    NSData *cdhash = ls_sha256(cd);
    NSData *cms = [self cmsForCodeDirectoryHash:cdhash signingTime:signingTime reserve:layout.cmsReserve error:error];
    if (!cms) return nil;
    NSData *superblob = ls_build_superblob(cd, requirements, cms);
    if (superblob.length > layout.datasize) {
        ls_fail(error, LSContainerSignerErrorSignature, @"superblob exceeds its reservation (internal error)");
        return nil;
    }
    [image appendData:superblob];
    [image setLength:(NSUInteger)layout.sigOff + layout.datasize];
    if (cdhashOut) *cdhashOut = cdhash;
    return image;
}

- (BOOL)layout:(ls_layout *)layout forLength:(NSUInteger)length requirements:(NSData *)requirements
   signingTime:(NSString *)signingTime error:(NSError **)error {
    uint64_t sigOff = ((uint64_t)length + 15) & ~(uint64_t)15;
    if (sigOff > UINT32_MAX) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"input too large");
    NSData *probe = ls_build_cms(_chain, _issuer, _serial,
                                 ls_signed_attrs_content([NSMutableData dataWithLength:LS_HASH_SIZE], signingTime),
                                 [NSMutableData dataWithLength:_signatureBound], _rsa);
    NSUInteger cdLength = ls_cd_length(_identifier, _team, ls_page_count(sigOff));
    uint64_t superblob = LS_SUPERBLOB_HEADER + cdLength + requirements.length + 8 + probe.length;
    uint64_t datasize = (superblob + 15) & ~(uint64_t)15;
    if (datasize > UINT32_MAX - sigOff) return ls_fail(error, LSContainerSignerErrorMalformedInput, @"signature too large");
    *layout = (ls_layout){ (uint32_t)sigOff, (uint32_t)datasize, cdLength, probe.length };
    return YES;
}

- (NSData *)cmsForCodeDirectoryHash:(NSData *)cdhash signingTime:(NSString *)signingTime reserve:(NSUInteger)reserve
                              error:(NSError **)error {
    NSData *attributes = ls_signed_attrs_content(cdhash, signingTime);
    CFErrorRef signError = NULL;
    NSData *signature = CFBridgingRelease(SecKeyCreateSignature((__bridge SecKeyRef)_key, self.algorithm,
                                                                (__bridge CFDataRef)ls_der(0x31, attributes), &signError));
    if (!signature) {
        NSError *e = CFBridgingRelease(signError);
        if (ls_key_access_denied(e))
            ls_fail(error, LSContainerSignerErrorKeyDenied, @"the keychain did not release the signing key: %@",
                    e.localizedDescription);
        else
            ls_fail(error, LSContainerSignerErrorSignature, @"SecKeyCreateSignature failed: %@",
                    e.localizedDescription ?: @"unknown error");
        return nil;
    }
    if (signature.length > _signatureBound) {
        ls_fail(error, LSContainerSignerErrorSignature, @"signature of %lu bytes exceeds the reserved %zu",
                (unsigned long)signature.length, _signatureBound);
        return nil;
    }
    NSData *cms = ls_build_cms(_chain, _issuer, _serial, attributes, signature, _rsa);
    if (cms.length > reserve) {
        ls_fail(error, LSContainerSignerErrorSignature, @"CMS exceeds its reservation (internal error)");
        return nil;
    }
    return cms;
}

@end

static BOOL ls_write_failed(NSError **error, NSString *path, int err, const char *tmp) {
    if (tmp) unlink(tmp);
    return ls_fail(error, LSContainerSignerErrorWrite, @"cannot write %@: %s", path, strerror(err));
}

BOOL LSWriteFileAtomically(NSData *data, NSString *path, NSError **error) {
    if (path.length == 0) return ls_fail(error, LSContainerSignerErrorWrite, @"empty output path");
    NSString *dir = path.stringByDeletingLastPathComponent;
    if (!dir.length) dir = @".";
    NSString *tmpl = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@".%@.XXXXXX", path.lastPathComponent]];
    NSMutableData *tmpName = [[tmpl dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    [tmpName appendBytes:"" length:1];
    char *tmp = tmpName.mutableBytes;
    int fd = mkstemp(tmp);
    if (fd < 0) return ls_write_failed(error, path, errno, NULL);
    const uint8_t *p = data.bytes;
    size_t left = data.length;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int err = n < 0 ? errno : EIO;
            close(fd);
            return ls_write_failed(error, path, err, tmp);
        }
        p += n;
        left -= (size_t)n;
    }
    if (fchmod(fd, 0644) != 0 || fsync(fd) != 0) {
        int err = errno;
        close(fd);
        return ls_write_failed(error, path, err, tmp);
    }
    if (close(fd) != 0) return ls_write_failed(error, path, errno, tmp);
    if (rename(tmp, path.fileSystemRepresentation) != 0) return ls_write_failed(error, path, errno, tmp);
    // The rename is durable only once the directory entry is: without this a crash can bring the
    // old container back after the caller was told the new one is in place.
    int dirfd = open(dir.fileSystemRepresentation, O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) return ls_fail(error, LSContainerSignerErrorWrite, @"cannot sync %@: %s", dir, strerror(errno));
    int synced = fsync(dirfd), err = errno;
    close(dirfd);
    if (synced != 0) return ls_fail(error, LSContainerSignerErrorWrite, @"cannot sync %@: %s", dir, strerror(err));
    return YES;
}
