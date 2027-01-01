#!/bin/bash
# Local diagnostic APK only; never part of the installed root payload.
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
root="$repo/out/guest-tests/android"
source_dir="$repo/tests/guest/android"
bt=$(python3 "$repo/tests/guest/android_sdk.py" build-tools)
api="$(python3 "$repo/tests/guest/android_sdk.py" platform)/android.jar"
ndk=$(python3 "$repo/tests/guest/android_sdk.py" ndk)
case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *) echo 'Diagnostic JNI build requires a supported NDK host' >&2; exit 1 ;;
esac
mkdir -p "$root/classes" "$root/dex" "$root/lib/arm64-v8a"
"$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android26-clang" \
    -O2 -shared -fPIC -Wall -Wextra -Werror "$source_dir/probe_jni.c" \
    -o "$root/lib/arm64-v8a/libksu_probe_jni.so"
javac -source 8 -target 8 -bootclasspath "$api" -d "$root/classes" "$source_dir"/src/io/github/kernelsuemulator/probe/*.java
"$bt/d8" --lib "$api" --min-api 26 --output "$root/dex" "$root"/classes/io/github/kernelsuemulator/probe/*.class
"$bt/aapt" package -f -M "$source_dir/AndroidManifest.xml" -I "$api" -F "$root/unsigned.apk"
(cd "$root/dex" && zip -q "$root/unsigned.apk" classes.dex)
(cd "$root" && zip -q unsigned.apk lib/arm64-v8a/libksu_probe_jni.so)
"$bt/zipalign" -f 4 "$root/unsigned.apk" "$root/aligned.apk"
if [ ! -f "$root/lab-key.jks" ]; then
    keytool -genkeypair -keystore "$root/lab-key.jks" -storepass android -keypass android -alias lab -dname 'CN=KernelSU Emulator Lab' -keyalg RSA -validity 3650 >/dev/null 2>&1
fi
"$bt/apksigner" sign --ks "$root/lab-key.jks" --ks-pass pass:android --key-pass pass:android --out "$root/probe.apk" "$root/aligned.apk"
echo "$root/probe.apk"
