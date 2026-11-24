#!/usr/bin/env bash
# Builds IntuneHook without Gradle, using the Android SDK build-tools directly.
#
# Requirements: JDK 8+, Android SDK with build-tools and at least one platform.
# Override SDK / API / BT below through the environment if yours differ.
#
#   ./build.sh            -> build/IntuneHook.apk (signed, debug key)
set -euo pipefail

SDK="${ANDROID_SDK}"
API="${API_LEVEL:-34}"
BT_VERSION="${BUILD_TOOLS:-35.0.0}"

BT="$SDK/build-tools/$BT_VERSION"
ANDROID_JAR="$SDK/platforms/android-$API/android.jar"

for f in "$ANDROID_JAR" "$BT/aapt" "$BT/lib/d8.jar" "$BT/zipalign" "$BT/lib/apksigner.jar"; do
  if [ ! -e "$f" ]; then
    echo "missing: $f" >&2
    echo "install the Android SDK build-tools and platform $API, or set ANDROID_SDK/API_LEVEL/BUILD_TOOLS" >&2
    exit 1
  fi
done
command -v javac >/dev/null || { echo "javac not found on PATH" >&2; exit 1; }
# d8 and apksigner ship as Java 11+ bytecode; javac itself is fine on 8.
JAVA_BIG="${JAVA_BIG:-java}"
[ -f "$JAVA_BIG" ] || JAVA_BIG="java"
command -v keytool >/dev/null || { echo "keytool not found on PATH" >&2; exit 1; }

# Git Bash reports POSIX paths (/f/...) which the Windows JDK cannot open, so ask for
# the native form when the shell supports it.
HERE="$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })"
OUT="$HERE/build"
CLASSES="$OUT/classes"
DEX="$OUT/dex"

rm -rf "$OUT"
mkdir -p "$CLASSES" "$DEX"

echo "== javac (stubs first, module sources against them)"
# The Xposed API stubs must NOT end up in the dex: the framework rejects modules that
# ship their own copy of de.robv.android.xposed.* ("The Xposed API classes are compiled
# into the module's APK"). So they are compiled to a separate directory that is only
# used as a compile classpath.
STUBS="$OUT/stub-classes"
mkdir -p "$STUBS"
find "$HERE/xposed-stubs" -name '*.java' > "$OUT/stub-sources.txt"
if ! javac -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$ANDROID_JAR" \
  -d "$STUBS" \
  @"$OUT/stub-sources.txt" > "$OUT/javac-stubs.log" 2>&1; then
  echo "javac (stubs) failed:" >&2
  cat "$OUT/javac-stubs.log" >&2
  exit 1
fi

find "$HERE/src" -name '*.java' > "$OUT/sources.txt"
if ! javac -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$ANDROID_JAR" \
  -classpath "$STUBS" \
  -d "$CLASSES" \
  @"$OUT/sources.txt" > "$OUT/javac.log" 2>&1; then
  echo "javac failed:" >&2
  cat "$OUT/javac.log" >&2
  exit 1
fi

if [ ! -d "$CLASSES/com/intunehook" ]; then
  echo "javac produced no classes" >&2
  cat "$OUT/javac.log" >&2
  exit 1
fi


echo "== check: no framework classes in the dex"
if [ -d "$CLASSES/de" ]; then
  echo "de.robv.android.xposed leaked into the output; the framework will reject the module" >&2
  exit 1
fi

echo "== d8"
find "$CLASSES" -name '*.class' > "$OUT/classes.txt"
"$JAVA_BIG" -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --lib "$ANDROID_JAR" --min-api 26 --output "$DEX" @"$OUT/classes.txt"

echo "== aapt package"
"$BT/aapt" package -f \
  -M "$HERE/AndroidManifest.xml" \
  -A "$HERE/assets" \
  -I "$ANDROID_JAR" \
  -F "$OUT/unsigned.apk"

echo "== add classes.dex"
( cd "$DEX" && "$BT/aapt" add "$OUT/unsigned.apk" classes.dex >/dev/null )

echo "== zipalign"
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

echo "== sign"
# The keystore lives next to this script but must never be committed (.gitignore has *.jks),
# and the password comes from the environment: a hard-coded one ends up in every clone.
KEYSTORE="${INTUNEHOOK_KEYSTORE:-$HERE/intunehook.jks}"
KS_PASS="${INTUNEHOOK_KS_PASS:-intunehook}"
if [ -z "${INTUNEHOOK_KS_PASS:-}" ]; then
  echo "   note: INTUNEHOOK_KS_PASS unset; using the local development default"
fi
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -keystore "$KEYSTORE" -alias intunehook \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -dname "CN=IntuneHook, O=local" >/dev/null 2>&1
  echo "   created $KEYSTORE"
fi
"$JAVA_BIG" -jar "$BT/lib/apksigner.jar" sign \
  --ks "$KEYSTORE" --ks-key-alias intunehook \
  --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --out "$OUT/IntuneHook.apk" "$OUT/aligned.apk"

echo "== done: $OUT/IntuneHook.apk"
ls -l "$OUT/IntuneHook.apk"
