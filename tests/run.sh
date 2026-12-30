#!/bin/bash
# tests/run.sh: the checks that run without a phone - the Rust MLS engine tests and the Java tests that don't
# need Android (Http size and time limits). Needs a JDK, cargo, and $ANDROID_HOME (for android.jar).
set -e
cd "$(dirname "$0")/.."
AJ=$(ls "$ANDROID_HOME"/platforms/*/android.jar | tail -1)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
mkdir -p "$OUT/src/dev/oddbyte/jivingjibe"
cp src/Http.java "$OUT/src/dev/oddbyte/jivingjibe/"
cp tests/java/dev/oddbyte/jivingjibe/*.java "$OUT/src/dev/oddbyte/jivingjibe/"
javac -nowarn -cp "$AJ" -d "$OUT/classes" "$OUT"/src/dev/oddbyte/jivingjibe/*.java
java -Xmx512m -cp "$OUT/classes:$AJ" dev.oddbyte.jivingjibe.HttpLimitsTest
(cd mls && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-../build/mls-host}" cargo test --release --locked --quiet)
