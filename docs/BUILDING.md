# Build from source

Use the checkout matching your intended bundles. The published v1.1.2 tag
describes the older UAPI-5 release; this checkout builds Next v3.5.0 userspace
with the maintained legacy UAPI-7 kernel implementation. Building requires Docker
in addition to the installation requirements in the README.

```sh
python3 ksu.py build --output out/core
python3 ksu.py build-susfs --output out/susfs
python3 ksu.py check-bundle out/core
python3 ksu.py check-susfs-bundle out/susfs
```

Use `out/core` and `out/susfs` as the installation bundle paths. The build
downloads checksum-pinned sources and produces matching modules, userspace tools
and source archives. Build and validate **both** bundles after changing a profile.
The Manager APK supplies the ARM64 `libksud.so` executable; the standalone release
asset is not substituted for it.

Each module builds in a fresh temporary source tree. The toolchain retains the
measured Android-common 4.19 header/layout base, GCC 9 and Clang/LLD 14 in an
updated, digest-pinned Ubuntu 22.04 image. A newer kernel source or compiler family
is not a safe substitute for the proprietary MuMu ABI. Manifests record the
immutable container image ID and installed package versions in `build_environment`.
Apt updates are not a frozen snapshot, so this is traceable provenance rather
than a promise of byte-identical future builds.

Validation checks source archives, recipe contents against this checkout,
payload checksums, ARM64 module metadata, absence of prebound runtime addresses,
and every import against the measured symbol inventory. A manifest is not a
signature or proof that a binary behaves like its source: use trusted release
checksums and retain runtime evidence tied to artifact hashes.

Host checks:

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q src scripts tests/guest ksu.py
```

Runtime qualification is documented in [tests/guest/README.md](../tests/guest/README.md). Host checks and successful compilation do not establish emulator compatibility.

Generated builds, evidence and transaction records live in ignored `out/` and `.work/` directories. Keep removal/migration plans, rollback disks and runtime evidence until recovery is no longer needed. Build scratch directories can be removed separately; do not delete an active transaction or its restoration inputs.

The diagnostic APK additionally requires a JDK, Android platform/build-tools and
an Android NDK. Its JNI library tests the actual app context; the normal installer
and core/SUSFS builds do not require the Android SDK or NDK. See the dated
[dependency matrix](PRODUCTION-2027-01-01.md) for observed versions and retained pins.

To create a complete local release ZIP from a Git checkout after qualification:

```sh
python3 scripts/package_release.py --output out/releases/KernelSU-Emulator-2027-01-01-mumu-pro-1.9.2-arm64.zip
```

The packager checks both qualified bundles, includes Git-visible source under
the repository's source/documentation directories, corresponding source archives
and licenses, and verifies every archived checksum. It excludes ignored research,
VM data and build scratch files. It does not publish anything or overwrite an
existing archive. Distribute the ZIP with its adjacent `.sha256` file.

The SUSFS build pins independent-LKM main `be2580f2` and applies `patches/susfs-main-mumu.patch`. Superseded SUSFS patch files were retired; their hashes and earlier audit references remain historical and are not combined with it. The profile lists the exact eight files whose upstream CRLF endings are normalized before zero-fuzz patching. Module package 1.4.0, engine 2.3.0-mumu4.19 and control protocol v2.4.0 have distinct meanings.

Build native diagnostics with `bash tests/guest/build-native.sh`, the APK with `bash tests/guest/build-android.sh`, and Frida fixtures with `bash tests/guest/build-frida-fixtures.sh`. Always use an isolated lab and run state-changing suites sequentially per instance. The January 1 audit records exact tested hashes and distinguishes host checks from runtime results.

Additional targeted guest regressions are `qualify_policy_roundtrip.py`, `qualify_framework_restart.py`, `qualify_frida_stalker.py`, and `qualify_frida_fork.py`. Use an explicit disposable instance. Fork qualification records QJS/V8 and Shell settings separately; `--overlap-fork-rpc` reproduces the asynchronous overlap case. `qualify_removal.py --instance INDEX --core out/core --susfs out/susfs --stock-defaults` exercises the destructive maintenance cycle on a lab while retaining owned canaries and saved preferences. Never select a primary instance for that suite.
