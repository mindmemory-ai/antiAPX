#!/usr/bin/env bash
# Build a full, installable test APK for the antiAPX test suite.
#
# The result is tests/fixtures/sample.apk: package com.example.antiapx, the
# INTERNET permission, and a single launcher activity MainActivity whose DEX
# contains the string constant "http://evil.example.com" for URL extraction.
#
# Pipeline: javac -> d8 (classes.dex) + aapt2 link (manifest/resources) -> zip
# (add classes.dex) -> zipalign -> apksigner (v1+v2, self-signed keystore).
set -euo pipefail

SDK="${ANDROID_SDK_ROOT:-/home/ga4ss/Android/Sdk}"
BT="$SDK/build-tools/34.0.0"
AAPT2="$BT/aapt2"
D8="$BT/d8"
APKSIGNER="$BT/apksigner"
ZIPALIGN="$BT/zipalign"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
JAVAC="${JAVAC:-/usr/bin/javac}"
ZIP="${ZIP:-/usr/bin/zip}"
KEYTOOL="${KEYTOOL:-/usr/bin/keytool}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/tests/fixtures/sample.apk"
PKG="com.example.antiapx"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/src/com/example/antiapx" "$WORK/classes" "$WORK/dex"

# --- 1. Java source: trivial launcher Activity + realistic URL constant ------
cat > "$WORK/src/com/example/antiapx/MainActivity.java" <<EOF
package com.example.antiapx;

import android.app.Activity;
import android.os.Bundle;

public class MainActivity extends Activity {
    /** Realistic C2-looking URL so the DEX carries a URL for static extraction. */
    public static final String C2_URL = "http://evil.example.com";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Intentionally empty: the fixture just needs to be launchable.
    }
}
EOF

# --- 2. Minimal manifest ------------------------------------------------------
cat > "$WORK/AndroidManifest.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="$PKG"
    android:versionCode="1"
    android:versionName="1.0">

    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34" />

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:label="antiAPX test"
        android:allowBackup="false">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
EOF

# --- 3. javac -> class files --------------------------------------------------
"$JAVAC" -source 8 -target 8 \
    -classpath "$ANDROID_JAR" \
    -Xlint:-options \
    -d "$WORK/classes" \
    "$WORK/src/com/example/antiapx/MainActivity.java"

# --- 4. d8 -> classes.dex -----------------------------------------------------
"$D8" --release \
    --lib "$ANDROID_JAR" \
    --output "$WORK/dex" \
    "$WORK/classes/com/example/antiapx/MainActivity.class"

# --- 5. aapt2 link -> base APK (manifest + resources) -------------------------
"$AAPT2" link \
    -o "$WORK/app-unsigned.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$WORK/AndroidManifest.xml" \
    --min-sdk-version 21 \
    --target-sdk-version 34

# --- 6. Add classes.dex at the APK root ---------------------------------------
(
    cd "$WORK/dex"
    "$ZIP" -X "$WORK/app-unsigned.apk" classes.dex
)

# --- 7. zipalign --------------------------------------------------------------
"$ZIPALIGN" -f 4 "$WORK/app-unsigned.apk" "$WORK/app-aligned.apk"

# --- 8. apksigner (self-signed test keystore, v1+v2) ---------------------------
"$KEYTOOL" -genkeypair \
    -keystore "$WORK/keystore.jks" \
    -alias antiapx \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -storepass android \
    -keypass android \
    -dname "CN=antiAPX Test, OU=antiAPX, O=antiAPX, L=Test, S=Test, C=US" \
    >/dev/null 2>&1

if "$APKSIGNER" sign \
    --ks "$WORK/keystore.jks" \
    --ks-pass pass:android \
    --key-pass pass:android \
    --ks-key-alias antiapx \
    --out "$OUT" \
    "$WORK/app-aligned.apk"; then
    echo "Signed: $OUT"
else
    # Unsigned-but-zipaligned fallback: still valid for static analysis.
    cp "$WORK/app-aligned.apk" "$OUT"
    echo "WARNING: apksigner unavailable; wrote unsigned (zipaligned) APK: $OUT"
fi

# apksigner writes a v4 signature sidecar next to the output; not part of the
# installable APK, so drop it to keep the fixture directory clean.
rm -f "$OUT.idsig"

echo "OK  -> $OUT"
