#!/bin/bash
set -e
export JAVA_HOME=$HOME/workspace/tools/jdk-17.0.21.1+2
export PATH=$JAVA_HOME/bin:$PATH
BT=$HOME/workspace/android-sdk/build-tools/35.0.0
AJAR=$HOME/workspace/android-sdk/platforms/android-35/android.jar
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT=$ROOT/build
mkdir -p "$ROOT/signing" "$HOME/workspace/your_files"
if [ ! -f "$ROOT/signing/logitauth.keystore" ]; then
  PASS="${LOGITAUTH_STOREPASS:?Define LOGITAUTH_STOREPASS}"
  keytool -genkeypair -keystore "$ROOT/signing/logitauth.keystore" \
    -storepass "$PASS" -keypass "$PASS" -alias logitauth \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=LogitAuth, O=DAVZ1337"
fi
PASS="${LOGITAUTH_STOREPASS:?Define LOGITAUTH_STOREPASS}"
rm -rf "$OUT"; mkdir -p "$OUT/res" "$OUT/gen" "$OUT/classes" "$OUT/dex"
$BT/aapt2 compile --dir "$ROOT/android/app/src/main/res" -o "$OUT/res.zip"
$BT/aapt2 link -o "$OUT/base.apk" -I "$AJAR" \
  --manifest "$ROOT/android/app/src/main/AndroidManifest.xml" \
  --java "$OUT/gen" --version-code 4 --version-name 1.3 \
  --min-sdk-version 29 --target-sdk-version 35 "$OUT/res.zip"
javac -source 11 -target 11 -encoding UTF-8 -cp "$AJAR:$ROOT/vendor/zxing-core-3.5.3.jar" \
  -d "$OUT/classes" "$ROOT"/android/app/src/main/java/com/logit/auth/*.java \
  $(find "$OUT/gen" -name '*.java')
cd "$OUT/classes" && jar cf "$OUT/app.jar" .
$BT/d8 --lib "$AJAR" --min-api 29 --output "$OUT/dex" "$OUT/app.jar" "$ROOT/vendor/zxing-core-3.5.3.jar"
cp "$OUT/base.apk" "$OUT/unsigned.apk"
cp "$OUT/dex/classes.dex" "$OUT/"
cd "$OUT" && zip -q unsigned.apk classes.dex
$BT/zipalign -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
$BT/apksigner sign --ks "$ROOT/signing/logitauth.keystore" --ks-pass "pass:$PASS" \
  --key-pass "pass:$PASS" --out "$ROOT/LogitAuth.apk" "$OUT/aligned.apk"
$BT/apksigner verify --print-certs "$ROOT/LogitAuth.apk" | head -3
ls -lh "$ROOT/LogitAuth.apk"
