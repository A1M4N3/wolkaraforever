// Command-line front for ContainerBuilder, so test_container_builder.py can run
// it against the same inputs as tools/build_signed_container.py --sign none.
#include "ContainerBuilder.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s <guest> <capture|-> <ios|iossimulator|macos> <output>\n", argv[0]);
        return 64;
    }
    CBPlatform platform;
    if (!strcmp(argv[3], "ios")) platform = CB_PLATFORM_IOS;
    else if (!strcmp(argv[3], "iossimulator")) platform = CB_PLATFORM_IOS_SIMULATOR;
    else if (!strcmp(argv[3], "macos")) platform = CB_PLATFORM_MACOS;
    else {
        fprintf(stderr, "unknown platform %s\n", argv[3]);
        return 64;
    }
    CBSummary summary;
    char error[512];
    CBStatus status = cb_build_container(argv[1], strcmp(argv[2], "-") ? argv[2] : NULL, platform, argv[4], &summary,
                                         error, sizeof error);
    if (status) {
        fprintf(stderr, "%s\n", error);
        return (int)status;
    }
    printf("%llu __TEXT pages, %llu rewritten at launch, first initializer at +0x%llx\n",
           (unsigned long long)summary.text_pages, (unsigned long long)summary.rewritten_pages,
           (unsigned long long)summary.first_initializer);
    return 0;
}
