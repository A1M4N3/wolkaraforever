#!/bin/bash
# The on-device page-container signer on macOS: its own suite, then its output read back by
# codesign and by the platform's verifier, then a compile of the app-side sources against the
# iOS SDK, which CI otherwise never builds.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
build="$root/build/local-signing"
mkdir -p "$build"
out=$(mktemp -d "$build/out.XXXXXX")
trap 'rm -rf "$out"' EXIT
wolkaraforever/tools/prepare.sh
cd "$root/build/platform"

ios_sdk=$(xcrun --sdk iphoneos --show-sdk-path)
printf 'int page_container_entry(int x) { return x * 3 + 1; }\nint page_container_data[4096] = { 1 };\n' \
    > "$out/fixture.c"
# An unsigned iOS dylib, with header room for the LC_CODE_SIGNATURE the signer adds.
xcrun clang -target arm64-apple-ios17.0 -isysroot "$ios_sdk" -dynamiclib -fno-stack-protector \
    -Wl,-no_adhoc_codesign -Wl,-headerpad,0x100 "$out/fixture.c" -o "$out/page-container.unsigned.dylib"

xcrun clang -fobjc-arc -Wall -Wextra -Werror -Ilauncher/LocalSigning \
    launcher/LocalSigning/LSContainerSigner.m tests/test_container_signer.m \
    -framework Foundation -framework Security -o "$build/test_container_signer"
"$build/test_container_signer" "$out/page-container.unsigned.dylib" "$out"

xcrun clang -fobjc-arc -O1 tools/sign_guest_local.m -framework Foundation -framework Security \
    -o "$build/sign_guest_local"
for signed in "$out/rsa.dylib" "$out/ec.dylib"; do
    "$build/sign_guest_local" --verify "$signed"
    details=$(codesign -d -vvv "$signed" 2>&1)
    grep -q '^Identifier=tolkara.page-container$' <<<"$details" || { echo "FAIL: codesign reads another identifier: $details"; exit 1; }
    grep -q '^TeamIdentifier=TESTTEAM01$' <<<"$details" || { echo "FAIL: codesign reads another team: $details"; exit 1; }
    grep -q 'flags=0x0(none)' <<<"$details" || { echo "FAIL: codesign reads flags other than none: $details"; exit 1; }
    entitlements=$(codesign -d --entitlements - "$signed" 2>/dev/null || true)
    [ -z "$entitlements" ] || { echo "FAIL: $signed carries entitlements: $entitlements"; exit 1; }
done
echo "LOCAL-SIGNING codesign and sign_guest_local --verify agree on rsa.dylib and ec.dylib"

sim_sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
for source in launcher/LocalSigning/LSContainerSigner.m launcher/LocalSigning/LSSigningIdentity.m \
              launcher/LocalSigning/LSLocalSigningViewController.m; do
    xcrun clang -fsyntax-only -fobjc-arc -fmodules -Wall -Wextra -Werror \
        -target arm64-apple-ios17.0-simulator -isysroot "$sim_sdk" \
        -Iruntime -Itranslation/Metal -Iauthorization -Iauthorization/App "$source"
done
echo "LOCAL-SIGNING app sources compile for iOS"
