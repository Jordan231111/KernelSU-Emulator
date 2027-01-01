#!/bin/bash
# Owned ARM64 diagnostics; this does not assert support for ARM32 execution.
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
ndk=$(python3 "$repo/tests/guest/android_sdk.py" ndk)
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  Linux) host=linux-x86_64 ;;
  *) echo 'Use a supported NDK host.' >&2; exit 1 ;;
esac
cc="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android26-clang"
out="$repo/out/guest-tests/native"
mkdir -p "$out"
for name in control_probe overlay_identity path_probe state_probe path_stress \
    kstat_stress mount_probe mount_lifecycle_probe io_probe selinux_probe \
    maintenance_probe surfaces_probe pagemap_probe frida_native_probe uname_admin_probe policy_roundtrip_probe vold_share_probe; do
  "$cc" -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra \
    "$repo/tests/guest/$name.c" -o "$out/$name"
done
"$cc" -O2 -shared -fPIC -pthread -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra \
  "$repo/tests/guest/stalker_blocking_probe.c" -o "$out/libstalker_blocking_probe.so"
