# KernelSU-Emulator

Install KernelSU Next and the MuMu SUSFS port on **MuMuPlayer Pro 1.9.2 for Apple Silicon**, with SELinux enforcing and MuMu's built-in root removed.

The installer uses MuMu's original kernel and the selected instance's private system disk. Other MuMu builds and Windows are unsupported.

This checkout contains the **January 1, 2027 update** for the supported ARM64 Android 12 / proprietary Linux 4.19 target: signed Next **v3.5.0** Manager/ksud, the maintained **legacy** kernel implementation with **UAPI 7**, and MuMu SUSFS **1.4.0** based on maintained independent-LKM main plus measured 4.19 adaptations. App and Manager seccomp filters remain active; root authorization is checked on every privileged control operation.

See the [current audit and component matrix](docs/PRODUCTION-2027-01-01.md), [complete SUSFS upgrade assessment](docs/SUSFS-UPGRADE-2027-01-01.md), [Windows comparison](docs/WINDOWS-COMPARISON-2027-01-01.md), and [Frida qualification](docs/FRIDA-PRODUCTION-2027-01-01.md). The December 31 audit is preserved as history.
## Download

The local dated delivery is `out/releases/KernelSU-Emulator-2027-01-01-mumu-pro-1.9.2-arm64.zip`, with its adjacent `.zip.sha256` file. It contains matching prebuilt `out/core/` and `out/susfs/` bundles, installer sources, source archives, documentation and licenses. It is not a newly published GitHub release. Verify it before extracting:

```sh
cd out/releases
shasum -a 256 -c KernelSU-Emulator-2027-01-01-mumu-pro-1.9.2-arm64.zip.sha256
```

The published [v1.1.2 release](https://github.com/Jordan231111/KernelSU-Emulator/releases/tag/v1.1.2) is the older v3.4.2/UAPI-5 snapshot. Use its matching source when installing those older bundles. Docker is needed to build from source, not to install the dated delivery.
Requirements:

- macOS on Apple Silicon and MuMuPlayer Pro **1.9.2**.
- Python **3.11.8 or later** and Android Platform Tools (`adb`).
- For fresh installation: `qemu-img` and `e2fsprogs` (`brew install qemu e2fsprogs`).
- Keep the MuMu launcher open. Docker is needed only to build from source.

Open Terminal in the extracted folder. Run `python3 ksu.py list` and replace `0` below with your intended instance index. Close games before commands that stop or restart an instance.

## Fresh installation

Uninstall any other root framework first. For Magisk, use its **Complete Uninstall**.

1. Install the core:

   ```sh
   python3 ksu.py install --instance 0 --bundle out/core
   ```

2. In Android, open **KernelSU Next → Superuser → Shell** and allow root for Shell.

3. Install the enforcing policy and SUSFS, then remove MuMu's root helpers:

   ```sh
   python3 ksu.py harden-existing --instance 0 --bundle out/core --susfs-bundle out/susfs
   python3 ksu.py clean-vendor-root --instance 0
   ```

4. Verify:

   ```sh
   python3 ksu.py verify --instance 0 --root
   python3 ksu.py verify-hardening --instance 0
   python3 ksu.py verify-susfs --instance 0
   python3 ksu.py verify-vendor-cleanup --instance 0
   ```

KernelSU Next should show **Working**. Test MuMu's Recent Apps button and Clear All. Grant other apps root individually.

If v1.1.0 stopped during the vendor-root check, rerun step 1 with this release. If it stopped during the offline SELinux label check, rerun step 3. The installer verifies the existing files and resumes the disk work. On an existing installation, apply the SUSFS startup update with `python3 ksu.py install-susfs --instance 0 --bundle out/susfs`.

Installation changes only the selected instance. Known hardening migrations and full removal stage a checked working disk and retain an original-system rollback copy. Userdata is not reset. Development and qualification used isolated labs; original instances 0 and 1 were not modified.

On a repeat core install, the installer checks the installed payload, init script, Manager APK, and running kernel before changing MuMu settings. An exact, healthy match returns `already_installed`. To update an existing installation, use matching current bundles and run `python3 ksu.py upgrade --instance 0 --bundle out/core`, then `python3 ksu.py harden-existing --instance 0 --bundle out/core --susfs-bundle out/susfs` and `python3 ksu.py clean-vendor-root --instance 0`. The hardening command migrates reviewed older policy/label recipes and updates SUSFS; an unknown modified recipe is preserved and rejected. These commands validate staged files and the next cold boot. Existing Shell/app grants and saved feature settings remain in place. A disabled SUSFS module stays disabled on update; enable it explicitly in Manager when wanted.

Keep Manager, daemon, kernel contract and bundles together. Updating only the
Manager APK can introduce an incompatible daemon. Bundle checks reject a stale
patch or build recipe even when the upstream commit did not change.

## Required settings

| Setting | Value |
| --- | --- |
| MuMu system disk mode | **Writable** |
| MuMu built-in root | **Off** after installation |
| Android `/system` mount | Read-only during normal use |
| SELinux | **Enforcing** |
| Hide SELinux modification | Your choice; saved On and Off both persist |
| AVC spoofing | **Off** by default; KernelSU's switch and the separately tested SUSFS audit hook are distinct |

MuMu's Writable setting selects the private disk containing the installation. Android's read-only `/system` mount protects that disk during normal use.

## Included components

- MuMu-compatible KernelSU Next **legacy** module at `aff55cb1`, with official **v3.5.0** Manager/daemon and the implemented **UAPI 7** contract. Its reported version is not parity with the main-branch kernel.
- Independent SUSFS LKM at `be2580f2`, with measured MuMu adaptations and selected v2.4 correctness backports; Sidex client at `78ad4265`. Engine **2.3.0-mumu4.19**, package **1.4.0**, and control protocol **v2.4.0** are separate identities. This is not full v2.4 or canonical SUSFS parity. Defaults cover path, module-name, mount and root-Manager UID filtering.
- SELinux labels and permissions for MuMu's graphics, media, input, toolbar, and hardware services.
- Fingerprint-checked optimizer repair and vendor-root removal.
- Installer, vendor-root cleanup, and verification commands.
- Integrated MuMu Disk Cleanup compatibility, including a fixed-purpose client and confined trim service.
- Confined startup for MuMu's fixed shared folders and native APK installation.

Zygisk, Xposed, and integrity modules are separate installations. The SUSFS port has limited coverage and cannot guarantee root hiding or hardware-backed device attestation.

Ordinary apps, Manager and granted app processes retain real SELinux and seccomp enforcement. Authorized processes receive a control FD during specialization; a newly granted, already-running app needs a restart to receive it. Revocation blocks later privileged control calls, including through a retained FD. It does **not** take UID 0, capabilities or a removed seccomp filter away from an already-running root process, including an app that explicitly elevates itself. Stop owned helpers explicitly, or cold-boot the instance to terminate them. The port does not fake Seccomp/NoNewPrivs or grant general root to UID 1000.

SUSFS disable/removal takes effect after a full MuMu stop/start. For **full core, hardening and helper removal**, use the [fingerprint-checked removal procedure](docs/REMOVAL.md). It restores available stock files, preserves userdata and unrelated configuration, and retains a rollback disk. Older lost custom labels or receiver settings cannot be reconstructed; `--stock-defaults` explicitly selects verified factory defaults. Factory MuMu is SELinux permissive, so complete stock restoration also restores that factory state. Manager's generic boot-image uninstall is not this port's removal method.

Support is **ARM64 only**. Every native APK examined in the two original installations had an ARM64 variant; no ARM32-only requirement was found. `CONFIG_COMPAT` and the Mac CPU do not establish ARM32 guest execution support.
## Guides

- [Architecture](docs/ARCHITECTURE.md)
- [SELinux and SUSFS](docs/SELINUX-SUSFS.md)
- [Service permissions and troubleshooting](docs/SERVICE-POLICY.md)
- [Disk Cleanup repair and qualification](docs/DISK-CLEANUP.md)
- [December 31 audit and component revisions](docs/AUDIT-2026-12-31.md)
- [All Windows fixes and applicability](docs/WINDOWS-COMPARISON-2027-01-01.md)
- [November 20 audit — historical](docs/AUDIT-2026-11-20.md)
- [Frida compatibility and qualification](docs/FRIDA.md)
- [Building](docs/BUILDING.md)
- [Guest tests](tests/guest/README.md)
- [Porting](docs/PORTING.md)

Original installer/test code is MIT-licensed; kernel modifications are GPL-2.0-only. Bundled components retain their upstream licenses. See [NOTICE](NOTICE.md).
