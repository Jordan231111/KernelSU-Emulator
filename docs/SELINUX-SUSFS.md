# SELinux and SUSFS

This profile uses KernelSU Next legacy with UAPI 7, signed v3.5.0 Manager/ksud, and the MuMu SUSFS package 1.4.0.

## Settings

| Setting | Value |
| --- | --- |
| SELinux | Enforcing |
| MuMu system disk | Writable |
| MuMu vendor root | Off |
| Hide SELinux modification | On or Off; the saved choice persists. The unset default is On |
| KernelSU AVC spoofing | Off; feature 10003 has no connected audit hook in this integration |

The hiding switch changes selected context/access-query output and status counters. Access checks remain active. Maintenance reads `/sys/fs/selinux/enforce` through authorized root to verify the real state.

The separate SUSFS `enable_avc_log_spoofing` command changes audit text, not access decisions. Keep enforcement active when configuring or testing it.

## Enforcement

The compatibility policy supplies the identities, labels and permissions required by MuMu's virtual-hardware services. Ordinary app domains enforce their access rules. KernelSU's explicit root domain is privileged and permissive. The [service-policy guide](SERVICE-POLICY.md) describes the domain and shared-folder permissions.

Installation uses the checksum-pinned standalone `magiskpolicy` compiler from Magisk 31.1. Supported migrations accept only the reviewed input files, policy serializations and label receipts. Compiler errors or diagnostic output stop installation.

Ordinary apps, Manager and granted app processes retain their seccomp filters. Authorized specialization supplies a control FD, and privileged operations check the caller's current authorization. Revocation blocks later requests; running root processes require explicit termination or a cold boot.

## Components

| Component | Selected implementation |
| --- | --- |
| Kernel Image and drivers | MuMu Pro 1.9.2, proprietary Linux 4.19.195 ARM64 |
| SUSFS engine | Independent LKM main [`be2580f2`](https://github.com/inforcqb/susfs4ksu-for-lkm/tree/be2580f29a1cefe9b15f2e53e964a6bd9bc0491e) with MuMu adaptations and selected correctness backports |
| Engine version | `2.3.0-mumu4.19` |
| Control protocol | `v2.4.0` |
| MuMu module package | `1.4.0`, module ID `mumu_susfs` |
| Universal client | Sidex [`78ad4265`](https://github.com/sidex15/susfs4ksu-binaries/tree/78ad42654cbae06a12a7b2991def2a29108388cd) |

The package includes the engine, `ksu_susfs`, the raw `susfs-sc` client, boot scripts, payload checksums and corresponding source. MuMu's scripts own startup. Canonical SUSFS kernel patches and Sidex's separate service/WebUI package are distinct components; the protocol version does not imply full canonical or v2.4 engine coverage.

## Startup and rule behavior

Startup hides the selected KernelSU/SUSFS module names, registers the configured root/policy paths, enables mount filtering and filters the root Manager's UID from other apps' priority queries. Defaults include `/data/adb`, the installer's system paths and the Disk Cleanup socket.

Kstat, open-redirection and mapping rules start empty. Additional modules and apps can require explicit rules. Caller identity, current KernelSU authorization and per-profile mount behavior determine which views apply; a root grant does not exempt an app's ordinary process from every filter.

| Feature | Behavior |
| --- | --- |
| Paths and directory entries | Filters selected filesystem/inode identities and hidden ancestors while preserving Unix modes and unrelated files |
| Persistent path rules | Refreshes registered paths when their inodes change; generation checks prevent obsolete refresh work from publishing a replaced rule |
| Mounts and FD metadata | Tags selected KernelSU/bind mounts, preserves tags through namespace clones and translates visible mount/FD views across detach and reuse |
| Kstat | Supports 256 rules, hashed lookup, statfs snapshots and configured metadata/full-clone views |
| Overlay identity | Uses lower-filesystem identity for filtered views and checks upper-directory collisions across superblocks |
| Open redirection | Applies configured redirects with controlled descriptor/path ownership and matching metadata views |
| Memory observations | Filters configured maps, smaps, rollup, map_files, memory and pagemap views; mixed-VMA filtering preserves neighboring output |
| UID queries | Filters configured UIDs in native get/setpriority and ioprio get/set operations; package-registry refresh removes expired entries |
| Module visibility | Filters the configured KernelSU/SUSFS names while retaining the vendor driver |
| Uname | Uses stock identity by default. The optional override changes the syscall view only |
| Command line | Supports a configured `/proc/cmdline` view; bootconfig is not this kernel's interface |
| Logging and AVC text | Runtime logging defaults Off. AVC text rewriting is separate from enforcement |

## Compatibility limits

- ARM64 is the supported execution ABI.
- Leave the optional uname override unset when syscall/proc/sys identity must agree.
- Canonical v2.4 mount-source access-denial and forced-SID/query-parser features are outside this port.
- Arbitrary later-loaded kernel-module sysfs resynchronization is not implemented.
- Package visibility depends on the selected Android add-ons. Hardware-backed attestation and universal resistance to detection are outside the qualification scope.
- KernelSU and SUSFS remain pinned until a cold boot; hot unload is unsupported.

The [feature assessment](SUSFS-UPGRADE-2027-01-01.md) and [production results](PRODUCTION-2027-01-01.md) specify coverage and limits for each mechanism.

## Metamodules

A metamodule supplies KernelSU's system-file mounting infrastructure. A module with a `system/` payload needs a compatible provider and qualification of its actual overlay or bind mounts. The current root/SUSFS setup does not require an additional mounting provider.

## Verification and removal

```sh
python3 ksu.py verify-hardening --instance INDEX
python3 ksu.py verify-susfs --instance INDEX
```

`verify-susfs` checks boot readiness, protocol and variant, and reports current-boot counters. Per-feature behavior is covered by the [guest suites](../tests/guest/README.md).

To stop loading SUSFS, disable **MuMu SUSFS** in Next's Modules screen and cold-boot. This leaves the enforcing core installation in place. Use [full removal](REMOVAL.md) to restore the core, hardening and vendor-helper state from verified stock material and installation records. Full factory restoration returns MuMu's factory policy state.
