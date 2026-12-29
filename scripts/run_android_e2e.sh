#!/usr/bin/env bash
# End-to-end validation against real D8 output, ART's dexdump verifier, and JVM execution.
# Reuses or downloads SDK build-tools/platform 34, ECJ, and dex-tools into a cache dir.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${SKLAPATI_E2E_CACHE:-$HOME/.cache/sklapati-e2e}"
WORK="$ROOT/target/e2e"
mkdir -p "$CACHE" "$WORK"

need_download() {
    local url="$1" out="$2"
    echo "Downloading $url" >&2
    curl --fail --location --silent --show-error --connect-timeout 20 --max-time 180 --retry 3 "$url" -o "$out"
}

if [ ! -x "$CACHE/android-14/d8" ]; then
    need_download https://dl.google.com/android/repository/build-tools_r34-linux.zip "$CACHE/bt.zip"
    (cd "$CACHE" && unzip -q -o bt.zip)
fi
if [ ! -f "$CACHE/android-34/android.jar" ]; then
    need_download https://dl.google.com/android/repository/platform-34-ext7_r03.zip "$CACHE/plat.zip"
    (cd "$CACHE" && unzip -q -o plat.zip)
fi
if ! command -v javac >/dev/null 2>&1; then
    if [ ! -f "$CACHE/ecj.jar" ]; then
        need_download https://repo1.maven.org/maven2/org/eclipse/jdt/ecj/3.38.0/ecj-3.38.0.jar "$CACHE/ecj.jar"
    fi
fi

DEXDUMP="$CACHE/android-14/dexdump"
D8="$CACHE/android-14/d8"
AJAR="$CACHE/android-34/android.jar"

cd "$ROOT"
cargo build --release
BIN="$ROOT/target/release/sklapati"
if [ -n "${SKLAPATI_BIN:-}" ]; then BIN="$SKLAPATI_BIN"; fi

rm -rf "$WORK/classes" "$WORK/gen" "$WORK/dex_all" "$WORK/dex_clean" "$WORK/harness"
mkdir -p "$WORK/classes" "$WORK/gen" "$WORK/dex_all" "$WORK/dex_clean" "$WORK/harness"
SRC=(tests/e2e/Calc.java tests/e2e/Buggy.java)
if command -v javac >/dev/null 2>&1; then
    javac -source 8 -target 8 -g -classpath "$AJAR" -d "$WORK/classes" "${SRC[@]}"
else
    java -cp "$CACHE/ecj.jar" org.eclipse.jdt.internal.compiler.batch.Main -source 8 -target 8 -g -nowarn -classpath "$AJAR" -d "$WORK/classes" "${SRC[@]}"
fi

mapfile -t CLASSES < <(find "$WORK/classes" -name '*.class' | sort)
"$D8" --lib "$AJAR" --min-api 26 --output "$WORK/dex_all" "${CLASSES[@]}"
"$D8" --lib "$AJAR" --min-api 26 --output "$WORK/dex_clean" "$WORK/classes/com/example/Calc.class"

echo "== Strict verification of D8 output =="
"$BIN" verify "$WORK/dex_all/classes.dex"
"$BIN" verify "$WORK/dex_clean/classes.dex" --deny-runtime-bugs

echo "== Runtime-bug gate must reject Buggy class =="
if "$BIN" verify "$WORK/dex_all/classes.dex" --deny-runtime-bugs >/dev/null 2>&1; then
    echo "error: expected --deny-runtime-bugs to reject provable runtime bugs" >&2
    exit 1
else
    echo "correctly rejected provable runtime bugs"
fi

echo "== Optimize and verify with both Sklapati and ART dexdump =="
"$BIN" optimize "$WORK/dex_all/classes.dex" "$WORK/dex_all/classes.opt.dex"
"$BIN" verify "$WORK/dex_all/classes.opt.dex"
"$DEXDUMP" -d "$WORK/dex_all/classes.opt.dex" > "$WORK/dexdump.out"
# ART verification only runs when dexdump is not given -j; -d forces a full verified parse.
if grep -q 'Failure to verify' "$WORK/dexdump.out"; then
    echo "ART dexdump rejected optimized DEX" >&2
    exit 1
fi
echo "ART dexdump verified optimized DEX"

if [ "${SKIP_DEX2JAR:-0}" != "1" ]; then
    echo "== Differential execution: JVM reference vs original/optimized DEX =="
    if [ ! -f "$CACHE/dex-tools-v2.4/d2j-dex2jar.sh" ]; then
        need_download https://github.com/pxb1988/dex2jar/releases/download/v2.4/dex-tools-v2.4.zip "$CACHE/d2j.zip"
        (cd "$CACHE" && unzip -q -o d2j.zip)
    fi
    bash "$CACHE/dex-tools-v2.4/d2j-dex2jar.sh" -f -o "$WORK/orig.jar" "$WORK/dex_all/classes.dex" >/dev/null
    bash "$CACHE/dex-tools-v2.4/d2j-dex2jar.sh" -f -o "$WORK/opt.jar" "$WORK/dex_all/classes.opt.dex" >/dev/null

    HARNESS_CP="$WORK/classes:$AJAR"
    if command -v javac >/dev/null 2>&1; then
        javac -source 8 -target 8 -nowarn -cp "$HARNESS_CP" -d "$WORK/harness" tests/e2e/Harness.java
    else
        java -cp "$CACHE/ecj.jar" org.eclipse.jdt.internal.compiler.batch.Main -source 8 -target 8 -nowarn -classpath "$HARNESS_CP" -d "$WORK/harness" tests/e2e/Harness.java
    fi

    # dex2jar 2.4 emits incomplete stack-map frames, so disable JVM bytecode verification
    # only for the dex2jar-translated jars (ART verification above checks the DEX itself).
    java -cp "$WORK/harness:$WORK/classes" Harness > "$WORK/run.jvm.txt"
    java -noverify -cp "$WORK/harness:$WORK/orig.jar" Harness 2>/dev/null > "$WORK/run.orig_dex.txt"
    java -noverify -cp "$WORK/harness:$WORK/opt.jar" Harness 2>/dev/null > "$WORK/run.opt_dex.txt"
    cmp "$WORK/run.jvm.txt" "$WORK/run.orig_dex.txt"
    cmp "$WORK/run.jvm.txt" "$WORK/run.opt_dex.txt"
    LINES="$(wc -l < "$WORK/run.jvm.txt" | tr -d ' ')"
    echo "MATCH: $LINES differential results identical across JVM, original DEX, and optimized DEX"
    sha256sum "$WORK/run.jvm.txt"
fi

echo "ALL E2E CHECKS PASSED"
