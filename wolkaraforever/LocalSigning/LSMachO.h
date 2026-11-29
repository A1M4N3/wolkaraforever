// WolkaraForever Local signing: the Mach-O side of signing a page container. It validates an
// unsigned thin arm64 dylib and stamps LC_CODE_SIGNATURE into it, growing __LINKEDIT over the
// signature that will follow.

#import "LSBytes.h"

NS_ASSUME_NONNULL_BEGIN

typedef struct {
    uint32_t ncmds;
    uint32_t sizeofcmds;
    size_t cmdsEnd;
    size_t contentStart;   // lowest file offset of content past the load commands
    bool hasText;
    uint64_t textFileoff, textFilesize;
    bool hasLinkedit;
    size_t linkeditCmdOff;
    uint64_t leVmaddr, leVmsize, leFileoff, leFilesize;
} ls_macho;

/// Fills `m` from `f`, or fails with LSContainerSignerErrorMalformedInput.
BOOL ls_macho_parse(ls_buf f, ls_macho *m, NSError **error);
/// Whether the 16 bytes after the load commands are free for LC_CODE_SIGNATURE.
BOOL ls_macho_check_signature_room(ls_buf f, const ls_macho *m, NSError **error);
/// The input with LC_CODE_SIGNATURE at `sigOff` for `datasize` bytes and __LINKEDIT grown to
/// cover it, cut at `sigOff`: the bytes the page hashes cover.
NSMutableData *_Nullable ls_macho_stamp_signature(NSData *input, const ls_macho *m, uint32_t sigOff,
                                                  uint32_t datasize, NSError **error);

NS_ASSUME_NONNULL_END
