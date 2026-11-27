#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 oddbyte
set -euo pipefail
cd "$(dirname "$0")"

: "${ANDROID_HOME:?set ANDROID_HOME to the SDK root}"
: "${ANDROID_NDK:?set ANDROID_NDK to the NDK root}"
: "${KS:?set KS to the signing keystore}"
: "${KS_PASS:?set KS_PASS to the keystore password}"
KS_ALIAS="${KS_ALIAS:-a}"
BT="$ANDROID_HOME/build-tools/${BUILD_TOOLS:-37.0.0}"
AJ="${ANDROID_JAR:-$(ls -d "$ANDROID_HOME"/platforms/*/android.jar | LC_ALL=C sort | tail -n 1)}"
HOST="${ANDROID_HOST_TAG:-linux-x86_64}"
TB="$ANDROID_NDK/toolchains/llvm/prebuilt/$HOST/bin"
DB_URL=https://oddbyte.dev/git/oddbyte/droidbard.git
DB="${DROIDBARD_DIR:-build/droidbard}"
ABIS="arm64-v8a armeabi-v7a x86_64 x86"

mkdir -p build out
if [ -d "$DB/.git" ]; then
    git -C "$DB" fetch -q "$DB_URL"
    git -C "$DB" reset -q --hard FETCH_HEAD
else
    git clone -q "$DB_URL" "$DB"
fi
echo "droidbard $(git -C "$DB" rev-parse --short HEAD)"
"$DB/build.sh"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${MLS_CC:-$TB/aarch64-linux-android30-clang}"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$TB/llvm-ar"
CARGO_TARGET_DIR="$PWD/build/mls" cargo build --manifest-path mls/Cargo.toml --release --locked --target aarch64-linux-android
MLS=build/mls/aarch64-linux-android/release/libmls_engine.so

T=build/apk
rm -rf "$T"
mkdir -p "$T/cls" "$T/dex" "$T/gen" "$T/lib/arm64-v8a"
"$BT/aapt2" compile --dir res -o "$T/res.zip"
"$BT/aapt2" link -I "$AJ" --manifest AndroidManifest.xml -o "$T/base.apk" --java "$T/gen" \
    --min-sdk-version 30 --target-sdk-version 36 --version-code "${VERSION_CODE:-1}" --version-name "${VERSION_NAME:-0}" \
    -A assets "$T/res.zip"
mapfile -t JS < <({ ls ./*.java; find "$DB/java" "$T/gen" -name '*.java'; } | LC_ALL=C sort)
javac -nowarn --release 17 -cp "$AJ" -d "$T/cls" "${JS[@]}"
find "$T/cls" -name '*.class' | LC_ALL=C sort > "$T/cls.txt"
"$BT/d8" --output "$T/dex" --lib "$AJ" --min-api 30 @"$T/cls.txt"

cp "$MLS" "$T/lib/arm64-v8a/"
for abi in $ABIS; do
    mkdir -p "$T/lib/$abi"
    cp "$DB/out/$abi/libdroidbard.so" "$T/lib/$abi/"
done
(cd "$T/dex" && zip -q -X ../base.apk classes*.dex)
(cd "$T" && zip -q -X -r base.apk lib)
"$BT/zipalign" -f -p 4 "$T/base.apk" "$T/al.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass "pass:$KS_PASS" --ks-key-alias "$KS_ALIAS" --out out/jivingjibe.apk "$T/al.apk"
rm -f out/jivingjibe.apk.idsig
sha256sum out/jivingjibe.apk
