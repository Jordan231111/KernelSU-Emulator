# MuMu service permissions

The supported MuMu image starts with SELinux permissive. Its virtual-hardware services need additional identities, labels, and permissions to run under enforcement.

## Permission groups

| Function | Processes/domains | Access |
| --- | --- | --- |
| Graphics and media | SurfaceFlinger, system server, media services, and virtual-hardware HALs | Read runtime configuration; use `/dev/vaddress` with driver commands `0x4c15–0x4c1a` |
| Service discovery and callbacks | Native MuMu helpers in `init`, Android service manager | Binder calls, handle transfers, and process-context lookup |
| Device creation | Kernel devtmpfs worker | Create nodes for virtual input devices |
| Mouse and keyboard | `nemuinput` in `init` | Use the vendor-labeled input device and `0x55` uinput commands |
| Recent Apps toolbar | MuMu bridge in `init` | Execute the fingerprint-checked `input`, `cmd` and `am` entry points with `shell_exec` labels; find the required input/activity services |
| Performance management | `nemu_sys_opt` in `init` | Read pressure counters and network metadata; control vendor `/proc` tunables |
| Crash reporting | `crash_dump` | Read MuMu runtime configuration |
| Fixed shared folders | Short-lived `mumu_shared_setup` | Mount only MuMu12Shared, global_shared and private_shared as labeled 9p filesystems; no caller-selected tag or path |
| Native APK installation | `system_app`, system server and installer | Read the labeled staging share; query the security server's access decision without receiving root or policy-control permissions |

The full rules are in `profiles/mumu-pro-1.9.2-arm64/hardening/policy.rules`. MuMu's native helpers share the `init` domain, so their grants apply to that domain. Vendor VM tunables use the general `proc` label. These permissions retain app isolation but differ from a stock phone's policy. KernelSU's root domain is privileged by design.

## Toolbar commands

MuMu's Recent Apps button executes `/system/bin/input`, a shell wrapper for `cmd input`. The repair labels those two entry points `shell_exec` and lets `init` discover `input_service`. It uses the existing shell-execution permission rather than granting execution across all `system_file` objects.

Test the actual toolbar button from Home and an app, then test Clear All. ADB key events run in the `shell` domain and do not test the native bridge's permissions.

## Service lifecycle

The optimizer repair accepts an existing control group only for the fingerprinted vendor binary and the expected `mkdir` failure. It preserves handling of other errors.

For central bridge changes, use a full MuMu stop/start. The Android framework caches its `nemuinit` Binder connection; restarting that bridge alone can restart Android. Input, graphics cleanup, optimizer, and power-button helpers can be tested independently under enforcement.

## Troubleshooting

1. Run `python3 ksu.py verify-hardening --instance INDEX`. Check actual enforcement, `boot_health`, file hashes, labels, and all 18 required services. A successful boot reports `boot_health: passed` and a completion marker matching the current boot. The health check never changes SELinux mode; `policy.log` records the boot ID and services that did not stabilize.
2. Reproduce the failed operation through its real input path. Distinguish a blocked button, app crash, and emulator restart.
3. Read the corresponding tombstone and recent SELinux denials. Match the service, resource, and operation before changing policy.
4. Test the repair after cold boot and repeated use. Confirm ordinary apps still fail protected-file access.

Keep SELinux enforcing while testing. The hiding switch does not supply missing permissions. Ordinary apps being denied private resources is expected.

For native APK installation, also check `sys.ksu_mumu.shared_ready` (must be `1`)
and `sys.ksu_mumu.shared_status`. `shared-mounts.log` records the fixed-share
helper's result. Core installation/upgrade supplies this repair; the existing
precompiled hardening recipe remains valid. An old hardened installation can
have healthy graphics while its shared folders are absent, so verify the actual
MuMu `install_apk` operation as well as ADB installation.

The helper runs once after labels/core readiness, retains only the capabilities
needed for mounting and preparing its fixed mountpoints, sets NoNewPrivs, and
exits. Its SELinux domain is enforcing. Mounts use real `nosuid,nodev,noexec`
flags and separate filesystem/file labels; no fake mount text or shared UID-1000
root profile is involved. A live-policy check verifies that ordinary apps cannot
transition to the helper domain. The installer can query SELinux `access` and
subscribe to policy-change notifications, but has no `setenforce` or `load_policy`
permission on the actual security-server type (`kernel`).

Do not grant broad toolbox capabilities or `init` execution of all `system_file`
objects merely to silence the old vendor script's denials. The fixed helper
avoids that path. Host-share execution is deliberately disabled; APKs are copied
into Android's normal install locations before execution.

## Installation checks

`harden-existing` checks the core installation and original vendor files before applying the current policy, labels, and helper repairs. It preserves the saved hiding preference and removes temporary staging files. Known earlier recipes migrate only after every affected file and the retained label receipt match reviewed fingerprints. Unknown changes are preserved and rejected; the migration does not overwrite them.

Accepted policy hashes must be inspected independently, including type attributes, ioctl permissions, and ordinary-app rules. See [guest tests](../tests/guest/README.md), [Building](BUILDING.md), and [Porting](PORTING.md).

## Instrumentation and policy lifetime

The qualified base remains globally enforcing; ordinary app domains are enforcing. KernelSU's explicit root domain is privileged and is marked permissive by KernelSU. Do not infer least privilege from the global flag alone. The policy proof separately checks that system_app cannot load policy/set enforcement, ordinary apps cannot enter the shared-folder setup domain, and system_app writes are restricted to the private share. Raw ADB Shell lacks traversal of the protected shared mount parent; authorized root helpers can perform deliberate file transfers. Native DocumentsUI read/thumbnail behavior is separate evidence.

Starting the optional Frida server adds real instrumentation permissions, including domain execmem and access to its file/memfd types. The initial January 1 build also lost Android's netlink-route config bit during policy export/reload. The current core's measured `policydb_read`/`policydb_write` adapter preserves an already-active restriction and exports the actual bit. Ordinary-app RTM_GETLINK denial, seccomp/SIGSYS and a SELinux-denied canary are checked through omitted-bit reloads and server startup; enforcement=1 alone is not the test. Server shutdown still leaves its instrumentation rules loaded, so a full MuMu stop/start restores the configured startup policy. The Gadget route is qualified against its own NeoZygisk/Vector policy baseline.

## Framework and shared-folder recovery

The vendor Zygote action launched `vdc volume abort_fuse` and then restarted `vold`, racing the Binder request against its service. The maintained action retains `vold`, as in [Android 12's Zygote definition](https://github.com/aosp-mirror/platform_system_core/blob/android-12.0.0_r34/rootdir/init.zygote64_32.rc), and keeps the explicit `vdc` domain. Vold receives only the missing search permission on the fixed share parent and unmount permission on `mumu_shared_fs` for its own cleanup. These permissions do not grant apps or Android's system UID general root.

The fixed-tag mount helper recognizes an existing share by its mount-table source, target, filesystem and descriptor device number. It does not assume `statfs.f_type == V9FS_MAGIC`: 9p2000.L reports the server's value, and the measured MuMu/APFS share reports `0xe21a`. Repeated setup preserves host-backed ownership and modes. Its dedicated domain can read its own proc mount table; the startup script rechecks all mount options and labels before reporting readiness.
