# Supported-target production qualification — January 1, 2027

This is the current delivery record for **macOS on Apple Silicon, MuMu Pro 1.9.2, ARM64 Android 12/API 32 and the proprietary Linux 4.19.195 kernel**. Research date: January 1, 2027 UTC. Compared local baseline: `4646e818cd6732b550317336940a190b9af8705d`. Qualification was captured before publication; the source changes were subsequently committed and pushed as `95d0691af1255f270bc9b43fed35e5bcbdfedcd4`. The generated ZIP is a local delivery, not a published GitHub Release.

This supersedes the earlier [January 1 snapshot](AUDIT-2027-01-01.md) and its Frida results where identified below. The [December 31 audit](AUDIT-2026-12-31.md) remains historical. Qualification applies to the exact artifacts and workflows listed here, not every optional upstream feature, every app or an assurance of undetectability.

The complete fix comparisons remain the [51-row Windows matrix](WINDOWS-COMPARISON-2027-01-01.md), [SUSFS applicability assessment](SUSFS-UPGRADE-2027-01-01.md), and [503-commit ledger](SUSFS-COMMITS-2027-01-01.md). These include the Windows initial import and distinguish canonical SUSFS, the independent LKM, userspace client and module packaging. A reported version is not implementation or ABI parity.

## Components and retained pins

| Component | Delivered / observed | Reason and scope |
| --- | --- | --- |
| MuMu / proprietary kernel / vaddress | Pro 1.9.2; `4.19.195-android-arm64-gedae1315d023` | User's supported target. Image `a19bc7d813b6ad627faa6683bfb928e45e36b53e25afb2ef3c257817f7bd73fc`, driver `b72640447fe408b65fe63e5bca4058a927ff828aa68ce1c42f537077748ad0cd`; neither is rewritten. |
| Kernel headers/layout | Android common `f931d3c324845b1be4337d27b565351fb581f206` plus measured task padding | An ABI basis, not the complete proprietary source. Retain measured offsets and assertions; newer headers do not add runtime APIs. |
| KernelSU kernel implementation | Maintained Next **legacy** `aff55cb161b41be6668079b32db9b8609c7640fa` + local fixes | Latest compatible maintained branch checked. Main v3.5.0 requires newer file-operation, page-table and seccomp interfaces absent from this Image. Kernel implementation is distinct from its reported userspace-compatible version. |
| Manager APK | Official signed **v3.5.0 / 33808** | Latest stable [release](https://github.com/KernelSU-Next/KernelSU-Next/releases/tag/v3.5.0) checked. Normal signed APK, same verified signing identity as the previous release; not the spoofed APK. |
| ksud | APK-embedded ARM64 daemon from `11c5ff88ed5da6dde1ffef055335352a37c36ae6` | Paired with that Manager. The differently hashed standalone asset is not substituted. Boot checks executable bytes, version and control contract. |
| KernelSU control ABI | **UAPI 7** | Implemented legacy operations, including UID snapshots/events and per-call authorization. This does not imply main-branch kernel, preinit or fastbootd feature parity. |
| Independent SUSFS engine | **main `be2580f29a1cefe9b15f2e53e964a6bd9bc0491e`**, engine label `2.3.0-mumu4.19` | Replaces `761b9308`. Stable `ver2.3.0` is `3f1c5bf5`; current main includes subsequent maintained fixes. Necessary local fixes were rebased and selected newer corrections adapted. |
| Independent v2.4 history | r9 `a1c23f877041643874f9217dfbfa1215df74baca`; feature head `24b2bae93c096c166f7c7a6403d6e3dc3e97d91c` | Prerelease/feature source, not the same as main: `8d317ed` reverted the v2.4 feature set from main. [503-commit ledger](SUSFS-COMMITS-2027-01-01.md) accounts for changes individually. |
| SUSFS client / protocol / packaging | Sidex client `78ad42654cbae06a12a7b2991def2a29108388cd`; control ABI **v2.4.0**; MuMu package **1.4.0** | Separate identities. Current client commands are tested; a protocol string or module version is not implementation parity. Sidex's separate service/WebUI package is not installed as a second startup owner. |
| Canonical SUSFS | `kernel-4.19`: v1.5.5, `001e6991`; `gki-android12-5.10`: v2.4.0, `f04b9e96` | Canonical built-in kernel patches cannot be loaded as replacement LKMs. The older `canonical_port_commit=784ac9e6` is a semantic reference, not the latest head. Twenty later canonical commits are separately assessed. |
| Policy compiler | Standalone Magisk **31.1**, source `0972f67d` | Fingerprinted stock input and compiled policy; no Magisk root installation. Known historical serializations/recipes have checked migration paths. |
| Build toolchain | Pinned Ubuntu 22.04 image; GCC 9 and Clang/LLD 14 | Retained compatible external-module toolchain. Manifests record image/package provenance. Future apt repositories are not a promise of bit-identical builds. |
| Host/runtime dependencies | Python 3.11.16, qemu-img 11.2.0, e2fsprogs 1.47.4, Docker 29.8.2; Android SDK/build-tools selected by `tests/guest/android_sdk.py`; NDK 30.0.16248370 for fixtures and NDK 29.0.14206865 for the Frida runtime build | Existing working tools retained. SDK/NDK are qualification dependencies, not required for normal bundle installation. |
| Frida family | Client/server/Gadget/inject **17.32.3**, tools **14.13.2**, qualified Java bridge | Current stable versions checked. Actual installed runtimes were tested; compatibility fixes were preserved. Server and Gadget policy effects differ. |
| Frida companions | DEXDump 2.0.1 maintained `a05c3c8`; IL2CPP bridge 0.14.0 `af361f5`; objection 1.12.5; r2frida 6.2.6; QBDI 0.12.1 | Current stable versions checked; actual workflows and limitations are itemized in the [Frida report](FRIDA-PRODUCTION-2027-01-01.md). |
| NeoZygisk / ZygiskFrida / Vector | Actual installed Neo 301-cc0bbba compatibility loader; ZygiskFrida 1.9.0/code 12; Vector 2.2/3120/API 102 | Retain actual working compatibility payloads. Current maintained Neo source plus its seven local edits builds separately but differs from the installed binary; no false source/binary equivalence. |
| Medusa / RMS | Medusa 3.9.6 lineage `0642cc6` + selector repair, Python Frida 17.32.3/tools 14.13.2; RMS 1.5.25 + repairs, Node Frida 17.32.3 | Actual environment mismatch and frontend bugs were corrected after isolated tests. Existing configuration, custom scripts and stronger compatibility changes were retained. |

Primary comparisons were rechecked: [Next releases](https://github.com/KernelSU-Next/KernelSU-Next/releases), [independent SUSFS releases](https://github.com/inforcqb/susfs4ksu-for-lkm/releases), and [Windows project](https://github.com/abdoghanem2011/KernelSU-Next-MuMu-Windows). Windows remains `db25bc5de12edffe3cf328d5f2f9dcc231f5ff05`, seven commits including the initial import; all-state issue/PR APIs returned empty lists on this date. The [current 51-row comparison](WINDOWS-COMPARISON-2027-01-01.md) preserves exact reference evidence and updates local dispositions.

## Final correctness and maintenance changes

| Confirmed problem | Implemented correction | Regression evidence |
| --- | --- | --- |
| MuMu policy exports omitted Android's netlink-route bit; policy editing could silently remove GETLINK restrictions | Measured 4.19 `policydb_read`/`policydb_write` return adapters retain an active platform restriction and serialize its actual value. Invalid headers fail. No synthetic syscall denial, changed app SID or fake enforcement | [Policy reload](audit-2027-01-01/production/policy-roundtrip.json): omitted-bit input, concurrent exports, ordinary app GETLINK denial, SIGSYS and denied-file canary, before/during/after Frida in both Shell modes. Same-rule canonicalization was checked with SETools |
| Warm Zygote recovery raced `vdc abort_fuse` with a vold restart; restricted share traversal prevented cleanup | Preserve vold across Zygote restarts as Android 12's upstream init does; retain the explicit vdc domain. Grant only vold's fixed share-parent search and fixed filesystem unmount permission | [Framework restart](audit-2027-01-01/production/framework-restart.json), [real vold share recovery](audit-2027-01-01/production/vold-share-recovery.json) |
| Shared-folder setup rejected already-mounted 9p shares because MuMu reports the server filesystem type | Verify the fixed 9p tag, mount target, mount table and descriptor device; preserve `O_NOFOLLOW` and mount only onto the expected tmpfs. Re-enter after framework boot completion | [Idempotence](audit-2027-01-01/production/shared-idempotence.json): repeated setup and partial-share recreation preserve host ownership/mode/inode |
| Policy compiler could exit zero after dropping a rule whose target type did not exist yet | Reject diagnostic output as well as nonzero exit. Keep the new shared-filesystem type's unmount permission with its early policy owner | Host regression and [silent final compilation](audit-2027-01-01/production/policy-compilation.json); fresh removal/reinstall cycle |
| Binary ADB exports could merge errors into payloads and hide remote failures | Use shell-v2 without a PTY, separate stderr and propagate remote status | Binary NUL/CR/LF/FF, exit-7 rejection, full native PNG CRC/pixel checks |
| MuMu acknowledged opens during framework recovery before an Activity resumed | Retry the idempotent native open once, require the requested resumed Activity, and retain strict callback error handling | Host regression and native APK/open checks; only the known existing-task 3002 reply has an observation-based recovery |
| ARM64 Stalker could retain a blocked thread in translated SVC code during unfollow | Track restartable syscall sites and leave through the normal departure path; preserve registers, flags and kernel restart behavior | [Stalker Shell On](audit-2027-01-01/production/stalker-shell1.json), [Off](audit-2027-01-01/production/stalker-shell0.json): pipe/futex remain blocked during unload, then return correct results; epoll EINTR is reported separately |
| Forked agents could reply through prematurely disposed DBus workers or close the parent's session | Close inherited transports normally, suppress orphan-child close notifications, and verify provider ownership | QJS/V8 fork stress and parent-session survival; [runtime patch](../patches/frida-fork-message-delivery.patch) |
| Inherited Java disposal in a raw fork child could suspend nonexistent ART threads and leave server shutdown waiting | Guard Runtime and JNI-handle destructors by their creating PID, obtained through libc `getpid` because GumJS `Process.id` is cached. Preserve parent ART locking/deoptimization fixes | 20 V8 cases, 40 controlled QJS/V8 cases, 20 RPC-overlap cases, then six active-session server restart/reconnect cases. The child must exec before Java use |
| Concurrent lab suites could overwrite shared output and accidentally read stale reports | Explicit per-run CLI/extra output paths; fork cases use their own report paths | Separate final lab reports and source hashes |
| Release source inventory mishandled deleted tracked patches | Honor Git deletions and include authorized new source files | Packager regression, extracted archive validation; superseded SUSFS patch hashes retained as history |

The earlier SUSFS modernization, seccomp FD provisioning, authorization checks, daemon ownership, safe removal, Medusa/RMS repairs and vendor cleanup remain in place. No broad UID-1000 root grant, blanket module chmod, fake seccomp/NoNewPrivs report, permissive app domain or arbitrary ABI/header advance was added.

## Exact tested artifacts

| Artifact | SHA-256 |
| --- | --- |
| KernelSU module | `2dc30c78f53c92f98f5202ad8ed9f4429cf6dada1ab24ee2621c8c8e742444a5` |
| SUSFS LKM | `8206d93b58e9952dce81510fa2876d298e2dde831b60146633579bf4a53431e8` |
| ksud | `6d2c496bb44e5b2f871b7513e940ac6d209002c898a8155b6b3cec9b937ad3a1` |
| Manager APK | `ae396d421dc4c27dfa4d3947cf78c4f3e38587fc65f52d2a7d0179c618354b50` |
| SUSFS client | `ce3f111e3b1310ab87668ec989a9abbf0c7ab424679942ebf48d8999b9b306fd` |
| Shared-folder helper | `32b1aa0ab2306fa883ef3eeacec0a666baa42de351d0f1b9a031c70820add9d2` |
| Shared-folder early policy | `807d3c56076a8df89a7b697c6c85827b8fb5c1cdfd7eff76ea737fff55da19c5` |
| Persisted enforcing policy | `b75918f066b7395b8faa2152f00179bc477d16677f526462c4a82bb5fd259c76` |
| Frida server | `a34767f8c678e065a27069c32eb5c9baf6aa66145a684688a4f9f244ec52dfb4` |
| Frida inject | `ecd812e3133cefd6a6546c41520830c73b68475ff27fc13ed9c186db958166e2` |
| Frida Gadget | `6992833a9b30a6832146ac49e74b7e7229d7e28524f7bcc05df3d677274b0592` |
| Java bridge | `7050f05ab4f1c52573673727e62f2cbc7e0fd8e5def52fcd18fd90bbd18a8f2f` |

The [production evidence index](audit-2027-01-01/production/evidence.json) records exported-report hashes and original-report hashes. It distinguishes intermediate failures from final observations; the earlier `0d634…` and rejected `06024…` Java bridge results are not relabeled. Clean bundle and ZIP checks are in [delivery validation](audit-2027-01-01/production/delivery.json).

## Validation and security boundary

- **Host and ABI:** 99 host tests passed. Clean core/SUSFS builds, recipe/source checksums, ARM64 ELF/vermagic/import checks and extracted ZIP validation are recorded separately from guest behavior. The 12 upstream value/index/publication/NX suites remain dated source-level evidence.
- **Kernel/runtime:** final surfaces, metadata/mount/FD behavior, SUSFS edges, service lifetime, Disk Cleanup and revocation suites passed. Default uname/proc/sys identity is consistent. Optional SUSFS uname override still affects only its syscall view; leave it disabled when cross-view consistency is required.
- **Privileges:** ordinary apps, granted apps and Manager retain seccomp2. A forbidden syscall produces real SIGSYS. Privileged control operations reauthorize on each call, including retained FDs. A newly granted running app must restart to receive its specialization FD. Revocation blocks future grants/requests; it cannot remove UID 0, capabilities or a removed filter already held by a running root process. Stop owned root helpers explicitly or cold-boot, then restart the ordinary app.
- **SELinux:** enforcement is real. The policy adapter preserves netlink-route restrictions across edits. Frida server still adds instrumentation allow rules; stopping it does not remove those rules. A full MuMu stop/start restores the configured startup policy. Gadget-only tests use their own NeoZygisk/Vector startup policy baseline, not a claim of unchanged base-only policy.
- **Removal:** the final install → upgrade → full uninstall → stock cold boot → reinstall cycle passed. Saved preferences and owned canaries survived. Removal uses fingerprinted stock and installation records. Unknown historical custom labels or receiver settings cannot be invented; `--stock-defaults` explicitly selects verified factory defaults. Factory removal restores factory permissiveness; it does not pretend the removed hardening still exists. See [Removal](REMOVAL.md).
- **Native MuMu:** native APK install/open, complete icon exports, fixed shared folders, real vold cleanup/re-entry, graphics, sensors, silent audio and repeated AVC/HEVC frame delivery passed. Native Mac input/Recent Apps/Clear All and Disk Cleanup observations retain their original artifact/date evidence. Later input repeats use ADB as explicitly authorized and are labeled accordingly, not presented as native Mac events.
- **Frida/workloads:** see the [tool/command matrix](FRIDA-PRODUCTION-2027-01-01.md). Five original suites, companion workflows, server restart/reconnection, background operation, Gadget configuration/lifecycle and actual initialized Archero/IL2CPP are separate results. A help/version check or advertised capability is not a workflow pass.

## Intentionally excluded or limited scope

The retained proprietary Image and drivers have no supported newer-source replacement. KernelSU main v3.5.0 and Windows x86_64/Android15/Linux6.1 layouts/APIs cannot be substituted for measured ARM64/Android12/Linux4.19 behavior. Compatible legacy and independent-main sources were upgraded together; applicable backports and each excluded v2.4 family are enumerated in the linked matrices.

ARM32 is outside completion scope: none of the inspected 163 installed APKs required ARM32-only native code (82 contained native libraries with ARM64 variants), and the guest rejects the ARM32 fixture. Host CPU and `CONFIG_COMPAT` are not execution evidence. Existing ARM kit files are preexisting tools, not a supported-device claim.

SUSFS does not provide full canonical/v2.4 parity, hardware-backed attestation or universal hiding. Experimental mount-source access-denial, forced SID/query-parser and arbitrary-hook/watchdog surfaces were not imported. Later arbitrary-LKM sysfs resynchronization is not implemented; no such workload was found. Frida strace remains unavailable on this kernel's missing runtime BTF/CO-RE/newer BPF facilities. The tested native/Java tracing routes work independently of that limitation.

Original instances 0/1, installed user configurations and unrelated work were preserved. The [cleanup record](audit-2027-01-01/production/cleanup.json) records final instance/process state and task-file removal. Historical audits, maintained regression source and production health helpers are retained; temporary captures, compiled probes, dumps, debug builds and lab rollback disks are not release contents.
