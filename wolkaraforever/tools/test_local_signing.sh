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

signer=(launcher/LocalSigning/LSContainerSigner.m launcher/LocalSigning/LSMachO.m launcher/LocalSigning/LSDER.m  launcher/LocalSigning/LSCodeSignature.m)
xcrun clang -fobjc-arc -Wall -Wextra -Werror -Ilauncher/LocalSigning "${signer[@]}" tests/test_container_signer.m \
    -framework Foundation -framework Security -o "$build/test_container_signer"
"$build/test_container_signer" "$out/page-container.unsigned.dylib" "$out"

# The identity fixtures come from the system's LibreSSL, whose PKCS#12 encryption SecPKCS12Import
# reads on every macOS; a Homebrew OpenSSL earlier in PATH would choose another.
cat > "$out/openssl.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[codesigning]
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
[plain]
keyUsage = critical, digitalSignature
CNF
/usr/bin/openssl genrsa -out "$out/key.pem" 2048 2>/dev/null
for kind in codesigning plain; do
    /usr/bin/openssl req -x509 -new -key "$out/key.pem" -config "$out/openssl.cnf" -extensions "$kind" -days 30 \
        -subj "/CN=Apple Development: Test Signer ($kind)/OU=TESTTEAM01" -out "$out/$kind.pem"
    /usr/bin/openssl x509 -in "$out/$kind.pem" -outform DER -out "$out/$kind.der"
done
/usr/bin/openssl pkcs12 -export -inkey "$out/key.pem" -in "$out/codesigning.pem" -passout pass:fixture-password \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -out "$out/identity.p12"
xcrun clang -fobjc-arc -Wall -Wextra -Werror -Ilauncher/LocalSigning -Ilauncher/App "${signer[@]}" \
    launcher/LocalSigning/LSSigningIdentity.m launcher/LocalSigning/LSContainerJob.m launcher/App/ExecutionMode.m \
    launcher/App/WKLocalization.m tests/test_local_signing_identity.m \
    -framework Foundation -framework Security -o "$build/test_local_signing_identity"
"$build/test_local_signing_identity" "$out/identity.p12" fixture-password "$out/codesigning.der" "$out/plain.der"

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
for source in "${signer[@]}" launcher/LocalSigning/LSSigningIdentity.m launcher/LocalSigning/LSContainerJob.m \
              launcher/LocalSigning/LSLocalSigningViewController.m; do
    xcrun clang -fsyntax-only -fobjc-arc -fmodules -Wall -Wextra -Werror \
        -target arm64-apple-ios17.0-simulator -isysroot "$sim_sdk" \
        -Iruntime -Itranslation/Metal -Iauthorization -Iauthorization/App "$source"
done
echo "LOCAL-SIGNING app sources compile for iOS"
