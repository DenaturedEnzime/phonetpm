#!/usr/bin/env bash
# Builds libphonetpm_mobile.so for Android ABIs and regenerates the Kotlin
# UniFFI bindings. Run inside `nix develop`.
#
# With --nix, the libraries come from the flake's android-libs package instead
# of cargo-ndk: always the release profile and both ABIs.
set -euo pipefail
cd "$(dirname "$0")/.."

PROFILE=${PROFILE:-release}
ABIS=${ABIS:-"arm64-v8a x86_64"}
JNI_DIR=android/app/src/main/jniLibs
KT_DIR=android/app/src/main/java

if [[ ${1:-} == --nix ]]; then
    LIBS=$(nix build -L --no-link --print-out-paths .#android-libs)
    mkdir -p "$JNI_DIR"
    # The store's old timestamps make cargo-ndk replace these again later.
    cp -r --no-preserve=mode --preserve=timestamps "$LIBS"/jniLibs/. "$JNI_DIR"
    BINDGEN_LIB=$LIBS/lib/libphonetpm_mobile.a
else
    # host dev build of the cdylib is used by bindgen to extract metadata
    # (release strips symbols, which removes the metadata section)
    cargo build -p phonetpm-mobile --lib
    BINDGEN_LIB=target/debug/libphonetpm_mobile.so

    # shellcheck disable=SC2086
    cargo ndk -o "$JNI_DIR" $(for a in $ABIS; do printf -- '-t %s ' "$a"; done) \
        build -p phonetpm-mobile --lib --${PROFILE}
    # iroh ships extra crate-types; only our cdylib is needed at runtime
    find "$JNI_DIR" -name 'libiroh*.so' -delete
fi

cargo run -p uniffi-bindgen -- generate \
    --library "$BINDGEN_LIB" \
    --language kotlin \
    --out-dir "$KT_DIR"

echo "native libs: $JNI_DIR"
echo "bindings:    $KT_DIR/uniffi/phonetpm_mobile/phonetpm_mobile.kt"
