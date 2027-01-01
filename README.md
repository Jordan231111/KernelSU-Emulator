# KernelSU-Emulator

Install KernelSU Next and the MuMu SUSFS port on **MuMuPlayer Pro 1.9.2 for Apple Silicon**, with SELinux enforcing and MuMu's built-in root removed.

The installer uses MuMu's original kernel and the selected instance's private system disk. Other MuMu builds and Windows are unsupported.

The stack supports ARM64 Android 12 on the proprietary Linux 4.19 kernel: signed Next **v3.5.0** Manager/ksud, the maintained **legacy** kernel implementation with **UAPI 7**, and MuMu SUSFS **1.4.0** based on maintained independent-LKM main plus measured 4.19 adaptations. App and Manager seccomp filters remain active; root authorization is checked on every privileged control operation.

See the [current audit and component matrix](docs/PRODUCTION-2027-01-01.md), [complete SUSFS upgrade assessment](docs/SUSFS-UPGRADE-2027-01-01.md), [Windows comparison](docs/WINDOWS-COMPARISON-2027-01-01.md), and [Frida qualification](docs/FRIDA-PRODUCTION-2027-01-01.md).

## Download

Download the [v1.2.0 installer ZIP](https://github.com/Jordan231111/KernelSU-Emulator/releases/download/v1.2.0/KernelSU-Emulator-v1.2.0-mumu-pro-1.9.2-arm64.zip) and [SHA256SUMS-v1.2.0.txt](https://github.com/Jordan231111/KernelSU-Emulator/releases/download/v1.2.0/SHA256SUMS-v1.2.0.txt) into the same folder. If you need the emulator, download [MuMuPlayer Pro Global 1.9.2](https://github.com/Jordan231111/KernelSU-Emulator/releases/download/v1.2.0/MuMuPlayer-Pro-Global-1.9.2.dmg).

From that folder, verify the installer ZIP before extracting it.

```sh
shasum -a 256 -c SHA256SUMS-v1.2.0.txt
```

The installer ZIP includes the prebuilt `out/core/` and `out/susfs/` bundles. GitHub's source archives require [building the bundles](docs/BUILDING.md) with Docker.

## Requirements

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

## Upgrade

Extract the new installer ZIP into a fresh directory. Run `python3 ksu.py list` there and replace `0` with your instance index. Close apps before the upgrade restarts MuMu.

```sh
python3 ksu.py upgrade --instance 0 --bundle out/core
python3 ksu.py harden-existing --instance 0 --bundle out/core --susfs-bundle out/susfs
python3 ksu.py clean-vendor-root --instance 0
```

Run the four [verification commands](#fresh-installation) after the upgrade. Shell and app grants, feature settings and the SUSFS enabled or disabled state carry over.

The installer checks file fingerprints before migrating a supported policy or label configuration. It stops on unrecognized changes. Hardening migrations and [full removal](docs/REMOVAL.md) retain a rollback copy of the selected instance's system disk and preserve userdata.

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
- [Production qualification and component revisions](docs/PRODUCTION-2027-01-01.md)
- [All Windows fixes and applicability](docs/WINDOWS-COMPARISON-2027-01-01.md)
- [Frida compatibility and qualification](docs/FRIDA.md)
- [Building](docs/BUILDING.md)
- [Guest tests](tests/guest/README.md)
- [Porting](docs/PORTING.md)

Original installer/test code is MIT-licensed; kernel modifications are GPL-2.0-only. Bundled components retain their upstream licenses. See [NOTICE](NOTICE.md).
