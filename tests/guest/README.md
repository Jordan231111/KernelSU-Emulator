# Guest qualification

Use a disposable lab and replace `INDEX` with its recorded instance index.
The original instances 0 and 1 are not the qualification targets.

Disk Cleanup qualification uses `maintenance_probe.c` (ARM64, built with the
same static guest compiler as the other native probes) and
`python3 tests/guest/qualify_disk_cleanup.py --instance INDEX`. It creates and removes
only its own files, checks reclaimed host allocation and retained-file hashes,
and exercises denied identities, unsupported commands, and disconnected clients.
The actual MuMu Data → Clean button is also tested separately; see
[the repair evidence](../../docs/DISK-CLEANUP.md).

These diagnostics exercise the real emulator and run on an explicitly selected instance with approved Shell root, the matching SUSFS module, and actual SELinux enforcing. They create their own test files and temporary mount; they do not install additional root grants. The harness checks that its diagnostic UID 19999 is unused.

## Native probes

Build with the same Docker toolchain used by the project:

```sh
mkdir -p out/guest-tests/native
docker run --rm -v "$PWD:/repo:ro" -v "$PWD/out/guest-tests/native:/out" \
  ksu-emulator-toolchain:22.04 sh -c '
  for name in path_probe io_probe mount_probe path_stress state_probe kstat_stress maintenance_probe mount_lifecycle_probe control_probe overlay_identity; do
    aarch64-linux-gnu-gcc-9 -O2 -static -pthread -Wall -Wextra \
      /repo/tests/guest/$name.c -o /out/$name
  done'
python3 tests/guest/qualify.py --instance INDEX
```

Use the actual instance index. The harness tests protected path access (including `O_PATH` and target aliases), unchanged Unix modes, concurrent path/directory activity, kstat, mapped-file observations, open redirection, bind-mount hiding, fdinfo and 30 new namespaces. It writes a JSON record in `out/guest-tests/` and cold-boots the instance afterward to clear transient map rules. The simulated unprivileged processes use UID 19999, zero effective capabilities and the `untrusted_app` SELinux domain. They complement the real APK test; they do not reproduce every Android zygote/category/profile detail.

The getdents stress has eight path workers and a separate observer reading the output buffer concurrently with directory syscalls. Its result records exactly how much was tested; it is not a claim of exhaustive scheduling coverage.

The kstat stress makes 160,000 stat calls while another thread checks the shared result buffers for the original inode. The public API and edge suites exercise the current Sidex client, filesystem identity, deferred/loop rules, full-clone metadata, map_files, smaps rollup, overlay copy-up views and AVC text separately:

```sh
python3 tests/guest/qualify_susfs_api.py --instance INDEX
python3 tests/guest/qualify_susfs_edges.py --instance INDEX
python3 tests/guest/qualify_susfs_uid.py --instance INDEX
python3 tests/guest/qualify_mount_lifecycle.py --instance INDEX
```

The mount lifecycle suite tests automatic KSU bind tagging, preservation of the
original filesystem view, FD-first reads in 120 new namespaces, visibility
off/on, 200 mount/unmount reuse cycles, and 1,100 simultaneous mounts beyond the
upstream ID cache's capacity. Its native launcher makes a private mount namespace
before creating mounts, avoiding propagation into Android's normal mount tree.
It checks lifecycle probe misses, allocation failures, cache saturation and the
actual FD ID's presence in the app's visible mount table.

The API suite additionally expects an ARM32 `path_probe32` built with the installed NDK; MuMu currently rejects its execution and the report records that result. The UID suite installs its own APK, exercises the independent LKM's priority UID filters and package removal, then removes it. These suites cold-boot afterward to clear transient rules and spoofed values. They retain JSON evidence in `out/audit/`.

Do not run a previously failed binary repeatedly after a panic. Inspect the host/guest logs and correct the failing hook before another attempt. The harness does not make backups.

## Real Android application

Install an Android SDK platform, build-tools, a JDK and an Android NDK. The
diagnostics select installed stable packages; `ANDROID_SDK_ROOT`,
`ANDROID_PLATFORM`, `ANDROID_BUILD_TOOLS` and `ANDROID_NDK_ROOT` can select them.
The APK targets SDK 32 and includes an ARM64 JNI library for actual app-context
authorization and seccomp measurements.

```sh
bash tests/guest/build-android.sh
```

The resulting `out/guest-tests/android/probe.apk` has a local diagnostic signing key in ignored output storage. Install it on the selected instance. Start `io.github.kernelsuemulator.probe/.ProbeActivity`. The app displays and writes `files/report.json` containing UI ticks, touches, sensor events, DNS, an HTTPS request to example.com, muted AudioTrack progress, and a protected-file read result.

The JNI report also contains real prctl values, netlink request errors and KSU
control-FD results. A disposable child tests the ordinary app's seccomp rejection
of reboot(2); do not call that syscall in the Activity thread. Ordinary apps,
Manager and granted app processes retain their app seccomp filter. Authorized
specialization supplies a CLOEXEC control FD, which the probe retains to test
same-process revocation. Explicit root escape has a separate filter transition;
revocation does not undo privileges already held by a running root helper.

```sh
python3 tests/guest/qualify_modernization.py --instance INDEX
```

This suite checks information/policy ioctl denial on an inherited descriptor,
orphan Shell ancestry, UAPI-7 snapshots/events, overlay identity across UID
specialization, actual APK grants/revocation, real enforcement and app services.
It refuses to overwrite an existing diagnostic package/canary, changes only that
package's grant, and removes its fixtures. Reports include the tested APK,
native-probe, kernel, daemon, engine and client hashes.

For repeat installation, disabled updates, engine removal/reinstallation and
three cold boots with a disposable standard module service:

```sh
python3 tests/guest/qualify_lifecycle.py --instance INDEX --core out/core --susfs out/susfs
```

Use a lab instance: this suite deliberately changes and restores the Shell
ancestry preference, exercises module enablement/removal, and installs/removes
the diagnostic APK through MuMu's own host API. It retains a report with artifact
hashes and boot IDs. Add `--experimental` only when qualifying candidate bundles.

For the shared-folder policy, export the **live** policy through already
authorized root, confirm `/sys/fs/selinux/initial_contexts/security` is
`u:object_r:kernel:s0`, then run on Linux with `python3-setools`:

```sh
python3 tests/guest/audit_shared_policy.py LIVE_POLICY_FILE
```

It checks the actual security-server target, ordinary-app transitions and helper
domain enforcement. It does not confuse unrelated security-class rules on
`ksu_file` with permission to change the security server. Keep proprietary policy
binaries local; publish the result and hash instead.

Create the canary as root on that instance:

```sh
printf protected > /data/local/tmp/ksu-selinux-canary
chmod 644 /data/local/tmp/ksu-selinux-canary
chcon u:object_r:system_data_file:s0 /data/local/tmp/ksu-selinux-canary
```

With enforcement active, the app must report **EACCES**, while UI/input, sensors, HTTPS and audio counters advance. The file is world-readable deliberately: ordinary Unix permission bits cannot explain the denial.

For the root test, launch with the Boolean intent extra `request_root=true`. First leave the app unapproved and confirm denial. Enable **MuMu Policy Probe** in Next's Superuser screen, force-stop/relaunch with that extra, and confirm the report contains UID 0, the `ksu` domain and the expected kernel API version. Its ordinary process must still fail the canary read. Revoke the grant and repeat the denial test. Uninstall the diagnostic APK and remove the canary afterward.

For release qualification, repeat three full host stop/start cycles, query `verify --root`, `verify-hardening` and `verify-susfs`, and cold-launch the app. Check `init.svc.opengl-gc`, SurfaceFlinger and sensorservice; do not accept `sys.boot_completed=1` alone as proof that every driver client is healthy. Test your actual workloads and any added metamodule/Zygisk components separately.

## SELinux hiding and preference persistence

Build the diagnostic APK as above. Build `tests/guest/selinux_probe.c` with an Android NDK ARM64 compiler, for example:

```sh
mkdir -p out/guest-tests/native
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android26-clang" \
  -O2 -static -Wl,--strip-all -Wall -Wextra tests/guest/selinux_probe.c \
  -o out/guest-tests/native/selinux_probe
python3 tests/guest/qualify_selinux_hiding.py --instance INDEX --leave-on
```

Use the NDK host directory appropriate to your computer and your explicit instance index. The harness tests hiding On, saved Off after cold boot, and saved On after another cold boot. It checks allowed/invalid/root contexts and an access query from a zero-capability UID 19999 process in the app_zygote domain. A pre-existing memory mapping carries results back because that domain cannot write the root shell's PTY; the tested SELinux interfaces are opened after dropping privileges. This does not grant the probe new policy permissions and does not simulate the entire app-zygote lifecycle.

The real APK separately checks UI, touch, sensors, networking, audio, denied root and the enforcement canary. It records SELinux status if accessible; some ordinary app domains are denied access to that interface. Authorized Shell root, SUSFS, vendor cleanup and all core services are checked in each case. Diagnostic files and the APK are removed afterward. `--leave-on` explicitly selects On at the end; without it, the original live value is saved again. No disk backup or clone is made.

## Video decoding and native input (required for policy changes)

Test surface-backed video decoding and MuMu's native input channel after policy changes.

With a JDK, Android SDK and `ffmpeg` installed:

```sh
python3 tests/guest/qualify_media.py --instance INDEX --repeats 3
python3 tests/guest/qualify_media.py --instance INDEX --size 1920x1080 --repeats 2
python3 tests/guest/qualify_media.py --instance INDEX --codec c2.android.hevc.decoder --encoder libx265
python3 tests/guest/qualify_media.py --instance INDEX --codec c2.android.vp9.decoder --encoder libvpx-vp9
```

Substitute the intended instance index. The harness generates its own two-second clip, uses Android's real codec service, imports graphic buffers, delivers frames to a SurfaceTexture and checks 60 frames plus end-of-stream. The client is UID 2000; the decoding service retains its real `mediaswcodec` identity. This is a media-service regression test, not a replacement for an ordinary-app isolation test. All generated classes, video clips and guest payloads are removed automatically.

Run the real APK probe separately. Click its text field in the **Mac MuMu window**, type `ksutest`, then click the report area. Confirm `nativeKeyboardText` and `touches` in `files/report.json`. Do not use `adb shell input` for this check: that bypasses the native input route. The probe checks forbidden file access once per launch to avoid flooding the audit buffer; relaunch it for a fresh isolation check.

Repeat the media and native-input checks after a cold boot and after restarting MuMu's native input/graphics helpers under enforcement. Check Binder service registration as well as process state. Do not hot-restart `nemuinit` as a normal health test: the vendor framework caches that bridge connection; use a full MuMu cold boot. Watch for a changed boot ID, service restarts and host API timeouts; an initial `running` value is insufficient. Close user apps before lifecycle testing.

For independent compiled-policy inspection on Linux with `python3-setools`:

```sh
python3 tests/policy_audit.py OLD_POLICY NEW_POLICY
```

The audit rejects changed permissive domains, type attributes or the covered ordinary-app/isolated-process rules, and prints the service-rule differences. Inspect each accepted policy serialization separately. Never publish proprietary MuMu policy binaries with the report.

## Recent Apps toolbar

After a cold boot with SELinux enforcing, click MuMu's **Recent Apps** toolbar button from Home and from Android Settings. Confirm task cards appear. Use **Clear All**, reopen Recent Apps, and confirm it is empty. Test Back, Home, and ADB input/package commands as well.

Use the native MuMu toolbar for this check. ADB's `KEYCODE_APP_SWITCH` runs in a different domain and does not exercise the bridge's command execution or service lookup.

Remove diagnostic APKs, guest probe files and temporary mounts after testing. Keep the JSON evidence in ignored `out/guest-tests/` and `out/audit/` storage so results remain traceable to the tested binary hashes.

## Existing Frida toolchain

[Frida qualification](../../docs/FRIDA.md) documents the 17.32.3 toolchain,
local compatibility corrections and reproducible commands. Build its
test-only DEX/library with `bash tests/guest/build-frida-fixtures.sh`. The main,
CLI, lifecycle, extra and helper suites operate sequentially on their named apps.
The January 1 final-artifact runs pass both controlled native and Java child-gating cases with Shell restrictions On and Off. This supersedes the earlier Java-fixture failure, not a claim that every application tolerates child gating. Java-heavy `frida-discover` teardown remains a separate failing case.

## January 1 regressions and companion workflows

Use a disposable lab; some suites install/remove the owned APK or cold-boot the selected instance. Build all native probes with `bash tests/guest/build-native.sh`.

```sh
python3 tests/guest/qualify_susfs_backports.py --instance INDEX
python3 tests/guest/qualify_revocation.py --instance INDEX
python3 tests/guest/qualify_frida_commands.py --instance INDEX --shell-mode 1
python3 tests/guest/qualify_frida_commands.py --instance INDEX --shell-mode 0
python3 tests/guest/qualify_frida_gadget.py --instance INDEX --cycles 30
python3 tests/guest/qualify_media.py --instance INDEX --list-codecs
```

The backport suite tests mixed-VMA and hugetlb pagemap output, preserves neighboring entries and restores the temporary huge-page pool. Revocation uses a real filtered app and an owned root helper; it does not pretend revocation removes existing root credentials. The command suite validates DEXDump output, objection, r2frida, portal join and compiler watch; it records discovery failure/strace unavailability individually. Gadget requires the explicitly configured compatible loader and library, and restores its exact configuration bytes.

Codec inventory is only manufacturer declaration. The current audit additionally decoded through both advertised c2.qti/OMX.qcom AVC and HEVC names, plus software HEVC, with complete frame/EOS/GL-texture checks. Existing software AVC, real app rendering, sensors and silent audio are separate observations.

Use `qualify_frida_unity.py` only with an explicitly authorized initialized Unity target and reviewed diagnostic agent. `qualify_frida_frontends.py` selects the actual maintained Medusa/RMS source and environment while creating isolated mutable copies; see [Frida instructions](../../docs/FRIDA.md). APKs, signing keys and game metadata dumps are not release payloads. Current artifact hashes, routes, commands and limits are in the [January 1 audit](../../docs/AUDIT-2027-01-01.md).
