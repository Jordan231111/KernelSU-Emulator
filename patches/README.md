# Compatibility patches

The kernel patches below modify GPL-2.0-only code. The NeoZygisk patch
retains its upstream GPL-3.0 license; the r2frida correction is MIT-licensed.
Upstream copyright notices remain applicable.

| Patch | Target | Purpose |
| --- | --- | --- |
| `mumu-task-layout.patch` | Android common `f931d3c324845b1be4337d27b565351fb581f206` | Match MuMu's measured task layout |
| `kernelsu-next-mumu.patch` | KernelSU Next legacy `aff55cb161b41be6668079b32db9b8609c7640fa` | Adapt loading and hooks to MuMu, assert measured layouts, reauthorize information ioctls and default to ADB-only Shell root; retain upstream UAPI 7 |
| `kernelsu-mumu-seccomp.patch` | The measured legacy MuMu kernel port | Preserve app/Manager seccomp and provision an authorized control FD; reauthorize privileged operations |
| `kernelsu-mumu-policy-roundtrip.patch` | Measured MuMu 4.19 `policydb_read/write` ABI | Preserve the real Android netlink-route policy flag through live policy export/reload |
| `frida-fork-message-delivery.patch` | Frida Core 17.32.3 | Close inherited DBus connections safely, suppress orphan-session notifications, and validate the provider that owns a closing session |
| `frida-stalker-syscall-restart.patch` | Frida Gum 17.32.3 ARM64/Linux | Retire traced restartable blocking syscalls through the ordinary departure path, preserving CPU state and original syscall restart |
| `susfs-main-mumu.patch` | Independent SUSFS main `be2580f29a1cefe9b15f2e53e964a6bd9bc0491e` | Active rebased 4.19 integration, lifetime/errno backports, map/FD/overlay identity and pagemap/rearm corrections |
| `neozygisk-frida-compat.patch` | NeoZygisk `cc0bbba7c2e0215b0f3fe1fb27e2ee88ade9e688` | Preserve unrelated mutable mappings, executable replacement permissions and reused source mappings; include the regression fixture |
| `r2frida-6.2.6-info.patch` | r2frida `6f9091ebe9273a85c42e37245be8b50cdce6008d` | Emit separate module-base and JNI-environment flags on Android |

Only the patches selected by each profile are applied. Superseded SUSFS patch files were removed after rebasing; do not stack historical patches on the current main patch. The build uses its exact revisions, the profile's configuration, and zero-fuzz patch application. SUSFS files listed in its profile are normalized to LF before patching. Recheck ABI assumptions before applying the patches to another kernel.

The old kernel UAPI-5 override is removed because the selected legacy source and
v3.5.0 userspace implement UAPI 7. The main-branch kernel is a distinct implementation.
No Windows x86 dispatcher, hardcoded disk identity, permissive-mode facade,
seccomp spoof or general UID-1000 root grant is imported. See the
[dated comparison](../docs/WINDOWS-COMPARISON-2026-12-31.md).

The optional `medusa-mumu-device-selection.patch` corrects noninteractive selection of a TCP-connected ADB device ID before interpreting an IP:port as a Frida server endpoint. It is applied to the maintained local Medusa source, independently of the guest build. Its existing modified Frida environment was inspected and the stronger known compatibility repairs were preserved during upgrade. See the Frida qualification for exact tool versions and scope.

`rms-mumu-compat.patch` targets RMS 1.5.25: correct Frida Node device selection, initialize Java for early spawn, wait for Android RPC completion, preserve the Java name used by custom scripts, and surface object/error messages. `scripts/prepare-rms-mumu.py RMS_DIRECTORY` validates source hashes and the matching Node/Python runtimes, preserves source/agent backups, and builds with the qualified Java bridge. It leaves installed configuration and custom scripts unchanged. Both this patch and the Medusa patch retain upstream GPL-3.0 licensing.

The Frida Gum and Core patches retain the [wxWindows Library Licence 3.1](LICENSE-wxWindows). The same patch is maintained in the installed undetected-Frida source under `compat/stalker-syscall-restart.patch`; its `compat/build-android.sh` applies it after the existing Android libc repair. Existing strongR/florida/rycoh99/zer0def, loader and bridge fixes remain. Syscall-containing blocks are deliberately excluded from persistent Stalker cache serialization because their restart-site metadata is runtime-only.

For a fresh undetected-Frida `b8e55b3` source checkout, copy the two `frida-*` runtime patches to `compat/stalker-syscall-restart.patch` and `compat/fork-message-delivery.patch`, then apply `undetected-frida-runtime-build.patch`. The already-maintained local checkout has this integration applied. Frida Core retains its own [upstream licence](LICENSE-frida-core).

`rms-mumu-class-enumeration.patch` is the reviewed incremental update from the earlier repaired RMS agent. It supplies both required Android class-enumeration completion callbacks; the full `rms-mumu-compat.patch` includes the same fix for a fresh 1.5.25 package. `prepare-rms-mumu.py` validates source hashes before either path. The Java bridge repair additionally suppresses inherited raw-fork destructors by actual libc PID, retaining parent ART synchronization.
