# Architecture

## Boot sequence

1. MuMu boots its original kernel and virtual hardware.
2. The instance's private system disk supplies `ksud`, `kernelsu.ko`, and the startup entry.
3. Startup verifies kernel/payload fingerprints, loads KernelSU, replaces ksud,
   checks its bytes and UAPI, and synchronously runs post-fs-data.
4. KernelSU Next's Manager controls root authorization and module startup.
5. The MuMu SUSFS package loads its engine and default hiding rules.
6. The SELinux setup applies labels and service permissions, enables enforcement,
   and checks startup health. After labels and the core are ready, a separate
   synchronous action mounts MuMu's three fixed 9p shares in a dedicated context.
   It reports failure separately; a hardened core is not ready if its shares fail.

Root applies to the Android guest. The modules target the exact kernel and driver fingerprints in the profile. Remove modules through a cold boot; hot-unload is unsupported.

## Components

| Component | Purpose |
| --- | --- |
| MuMu kernel and drivers | Preserve the emulator's virtual-hardware interfaces |
| KernelSU Next legacy port | Provide root on MuMu's 4.19 ARM64 kernel |
| Official Next Manager/daemon | Manage app authorization and module startup |
| MuMu SUSFS LKM | Filter selected filesystem, module, and mount observations |
| Shared-folder startup helper | Restore fixed host shares and native APK installation without a general UID-1000 root grant |
| SELinux compatibility policy | Allow required virtual-hardware operations while retaining app isolation |
| `ksu.py` | Install, verify, and maintain one selected instance |

## Storage

MuMu's **Writable** setting selects the instance's private system disk. Selecting Readonly bypasses the installed files. Android normally mounts `/system` read-only; maintenance remounts it only while replacing checked files.

Core updates verify staged payloads before replacing owned files. Hardening migrations and full removal prepare a separate system disk, retain a rollback image, and record resumable phases before switching the instance to the prepared disk. After the labels and KernelSU are ready, SELinux startup enables enforcement and exits. SELinux stays enforcing while a separate check observes core-service stability after Android reports boot completion. An enabled MuMu SUSFS module attempts startup on every boot and checks the running kernel and payload before loading. The installer reports a verification failure and leaves module enablement under Manager control.

## Vendor-root cleanup

The cleanup command removes recognized MuMu su/console helpers and their startup actions. A replacement startup helper launches the normal emulator API service without its su-dependent boot receiver. Graphics, input, and hardware services remain installed.

## SELinux and SUSFS

The supported MuMu image starts permissive. The compatibility policy supplies service identities, labels, and virtual-hardware permissions needed for enforcement. [Service policy](SERVICE-POLICY.md) describes their scope.

The SUSFS engine is an adapted independent LKM. It hides configured root/policy paths and module names and enables mount filtering. [SELinux and SUSFS](SELINUX-SUSFS.md) describes settings and limitations.

## Runtime logs

The five startup logs in `/data/adb/ksu-emulator` are `boot.log`, `policy.log`,
`susfs.log`, `platform-service.log`, and `shared-mounts.log`. Startup and
boot-completion actions trim each to its newest 64 KiB. There is no background
watcher or archive. Android and third-party app logs retain their own policies.

## Contracts and authorization

The kernel implementation is legacy `aff55cb1` plus the MuMu patch. The signed
v3.5.0 APK and its embedded daemon come from `11c5ff88`. Both implement the tested
UAPI-7 operations; the main-branch kernel, GKI modules, optional preinit runner
and fastbootd rescue are not thereby part of this port. The official daemon's
embedded GKI SUSFS autoloader stays disabled for the MuMu module.

Control-FD acquisition and information getters check the current root/Manager/SU
authorization. A retained FD does not preserve those getter permissions after
revocation. Policy updates require both UID 0 and SELinux load-policy permission.
Shell grants additionally default to an ADB/KernelSU ancestor check; saved owner
preferences remain effective. Ordinary apps, granted apps and Manager retain their app seccomp filter. Authorized specialization supplies a CLOEXEC control FD instead of requiring a reboot syscall from the filtered app. Every privileged ioctl rechecks current authorization. A grant made after process startup requires an app restart for FD provisioning; revocation rejects later privileged requests in the same process. Explicit root escape removes the filter only from the resulting root helper. Revocation cannot strip privileges or restore filters already removed from such a helper; stop owned helpers or cold-boot the instance. Actual app isolation is tested independently of visibility flags.

See [the current audit](AUDIT-2027-01-01.md) for source/artifact identity and the
[Windows comparison](WINDOWS-COMPARISON-2027-01-01.md) for the different x86/6.1 architecture.

## Current independent SUSFS integration

The active engine is maintained main `be2580f2`, not the formerly retained `761b9308`. A single rebased patch carries the measured 4.19 ABI adapters and selected v2.4 fixes. The [complete applicability ledger](SUSFS-UPGRADE-2027-01-01.md) distinguishes inherited refactors, backports, excluded experiments and unresolved behavior. The source layout is split into entry, state, policy and physical hook layers; target-specific sleepable wrappers handle VFS ownership where generic probe callbacks cannot safely release a path.

The pagemap adapter filters each completed PMD/hugetlb VMA callback's output. It does not alter page tables or adjacent entries. The main path index publishes inode/device rules through RCU, and loop refresh checks a generation before committing. Core and SUSFS self-pin until cold boot, while hook teardown still retains ownership on failed restoration. That does not claim successful fault-injection testing or support for hot unload.

Known hardening migrations and [full removal](REMOVAL.md) validate fingerprints and installation records before staging disk changes. An original-system rollback copy is retained; unrelated files and userdata survive. Factory restoration cannot recover custom state an old installer never recorded.

## Policy export and reload

MuMu's vendor `policydb_write` omits the Android netlink-route config bit from binary exports. Generic policy editors can also omit it. The core registers measured 4.19 return probes for `policydb_read` and `policydb_write`: successful parses preserve an already-active platform restriction, and successful exports serialize the database's actual flag. Header/ABI mismatches fail instead of emitting a misleading protected-policy image. The adapter changes no allow rule, app SID, seccomp mode or reported syscall result. It is active even when the optional SUSFS module is disabled. This preserves a platform control across authorized edits; it is not a security boundary against an already-privileged root process.

The shared-folder setup is idempotent across boot completion and framework recovery. It verifies the three fixed 9p tags against mount information and the open descriptor's device, preserving the host's directory metadata. The vendor-reported statfs type is opaque. The Zygote restart path retains vold instead of racing an asynchronous abort request against a forced vold restart. Native application opening retries one acknowledged but unobserved launch, and still requires the requested Activity to be resumed.
