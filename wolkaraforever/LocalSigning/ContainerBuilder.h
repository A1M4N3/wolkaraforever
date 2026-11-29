#pragma once
#include <stddef.h>
#include <stdint.h>

// Builds the unsigned Local signing page container that runtime/SignedImage.c
// accepts, byte for byte what tools/build_signed_container.py --sign none
// writes. Plain C over POSIX files: no Apple frameworks, so it builds and is
// tested on any host as well as on the device. Signing is a separate step.

// The code-signing identifier the signer gives the container. It is not part
// of the unsigned bytes.
#define CB_CONTAINER_IDENTIFIER "tolkara.page-container"

typedef enum {
    CB_PLATFORM_IOS,
    CB_PLATFORM_IOS_SIMULATOR,
    CB_PLATFORM_MACOS,
} CBPlatform;

typedef enum {
    CB_OK = 0,
    CB_ERROR_ARGUMENT,  // a null path or an unknown platform
    CB_ERROR_IO,        // reading an input, or writing, syncing or renaming the output
    CB_ERROR_GUEST,     // the executable is not one Local signing can carry
    CB_ERROR_CAPTURE,   // the capture is not this executable's final __TEXT
    CB_ERROR_REWRITTEN, // the first initializer lies inside the pages rewritten at launch
} CBStatus;

typedef struct {
    uint64_t text_pages;        // 16 KiB pages of __TEXT carried by the container
    uint64_t rewritten_pages;   // leading pages that differ from the on-disk bytes
    uint64_t first_initializer; // offset of the first initializer from the start of __TEXT
} CBSummary;

// guest_path: the macOS executable, thin or fat (its arm64 slice, never arm64e).
// capture_path: the executable's final (post-unpack) __TEXT image, exactly
// __TEXT's vmsize bytes; NULL builds from the on-disk __TEXT, which is right
// only for executables that do not rewrite their own code at launch.
// The container is written to a temporary file beside output_path, synced and
// renamed over it; on failure output_path is untouched. summary may be NULL.
// error receives a message on failure (never on success).
CBStatus cb_build_container(const char *guest_path, const char *capture_path, CBPlatform platform,
                            const char *output_path, CBSummary *summary, char *error, size_t error_size);
