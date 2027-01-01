# Third-party components

This repository's original Python, shell, and verification code is MIT-licensed. Kernel patches and the native Disk Cleanup and shared-mount helpers are GPL-2.0-only. The freestanding Disk Cleanup client is MIT-licensed; file-level SPDX notices identify both. The optional NeoZygisk compatibility patch retains GPL-3.0; the r2frida correction retains MIT. Frida bridge corrections target the existing upstream distribution and retain its upstream licensing.

The build downloads and modifies these components:

| Component | Pinned source | License |
| --- | --- | --- |
| Android common kernel headers/build infrastructure | [f931d3c](https://github.com/aosp-mirror/kernel_common/tree/f931d3c324845b1be4337d27b565351fb581f206) | Linux kernel GPL-2.0 with upstream file-level exceptions |
| KernelSU Next kernel implementation | [aff55cb1, legacy branch](https://github.com/KernelSU-Next/KernelSU-Next/tree/aff55cb161b41be6668079b32db9b8609c7640fa) | GPL-2.0-only |
| Independent SUSFS LKM and raw control client | [main be2580f2](https://github.com/inforcqb/susfs4ksu-for-lkm/tree/be2580f29a1cefe9b15f2e53e964a6bd9bc0491e) | GPL-2.0; derived components retain upstream notices |
| Sidex universal SUSFS client | [78ad4265](https://github.com/sidex15/susfs4ksu-binaries/tree/78ad42654cbae06a12a7b2991def2a29108388cd) | AGPL-3.0; corresponding source is included in the SUSFS bundle |
| KernelSU Next Manager and ksud | [v3.5.0](https://github.com/KernelSU-Next/KernelSU-Next/tree/v3.5.0) | GPL-3.0-or-later and upstream component licenses |

The upstream KernelSU project by weishu and KernelSU Next contributors provide the root implementation. This repository supplies the measured MuMu ABI adaptations, orchestration, and validation. It is not affiliated with NetEase or either upstream project.

MuMu's `Image`, proprietary driver binaries, APKs, and VM disks are not checked into this repository. The configuration records observed kernel build options; it contains no emulator account or device identity data.

If distributing built kernel modules or upstream application binaries, include their corresponding source and applicable licenses. The repository's pinned source URLs, patches, configuration, and build recipe identify the module's inputs. Do not redistribute a binary alone while omitting its source obligations.

SELinux repair downloads the official Magisk v31.1 APK to extract the GPL-3.0 standalone policy compiler. The installer pins SHA-256 hashes for the APK and binary. [Corresponding Magisk source](https://github.com/topjohnwu/Magisk/tree/0972f67d97f9b6302b67c5171283330c74114b4a)

The overlay collision guard was adapted from the Windows comparison commit
[94e8ffaf](https://github.com/abdoghanem2011/KernelSU-Next-MuMu-Windows/commit/94e8ffafb6ef78784ad7fdf23e8ee2c5581d2115).
The information-ioctl authorization comparison is documented in
[the complete applicability matrix](docs/WINDOWS-COMPARISON-2027-01-01.md).

Optional Medusa and RMS compatibility patches retain their projects' GPL-3.0 licensing. The RMS preparation helper generates an agent from the user's installed, qualified Frida Java bridge; those upstream bridge notices remain applicable. Frida/NeoZygisk/Vector/RMS runtimes, proprietary game APKs/assets, VM disks, application dumps and signing keys are not included in this repository's release ZIP.

The optional ARM64 Stalker syscall-restart patch modifies Frida Gum 17.32.3 under the wxWindows Library Licence 3.1; see `patches/LICENSE-wxWindows`. Its source and the exact qualified runtime hashes are recorded in the Frida audit.

The optional Frida Core fork-recovery patch retains its upstream wxWindows licence and exception terms in `patches/LICENSE-frida-core`; it corrects connection lifetime during fork recovery.
