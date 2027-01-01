# Adding an emulator profile

A profile must describe a measured kernel, not just an Android version or product name.

1. Collect `uname -r`, `uname -v`, CPU architecture, `/proc/config.gz`, module metadata, and the boot layout. Use `probe` before making changes. Keep device identifiers and personal filesystem data out of committed reports.
2. Identify the kernel source base and compare structure layouts with vendor DWARF/BTF where available. A matching release string alone is insufficient. Recover actual field offsets before loading a module.
3. Compile against the target configuration. Inspect undefined symbols, function prototypes, structure sizes, stack-protector behavior, and module versioning/signatures. Reject missing symbols and references into freed init code.
4. Test on the explicitly selected emulator instance. Prove the KernelSU control API and an allowed non-root UID becoming root. Prove a denied UID stays denied with vendor root disabled.
5. Verify manager authentication, ordinary shell execution, `execveat`, cold boots, boot scripts, and failure reporting. Test graphics and Android startup after the kernel integration. Known hardening migration and removal use verified working copies and retained original-system rollback images. Unknown file changes must fail closed; userdata must not be reset.
6. Add immutable source revisions and SHA-256 checksums. Extend the profile loader and build script's explicit target list only after those tests pass. Extend the build recipe and qualify runtime behavior for each additional target.

For a modern GKI target, investigate the upstream module and KMI path first. For a vendor non-GKI target, retaining its kernel can preserve emulator drivers, but requires measured ABI compatibility. Replacing a whole kernel remains an option when the necessary vendor source and boot path are available.

The current MuMu profile uses a Docker Linux toolchain and an Android common source base. Its build-time structure padding matches that measured kernel; remeasure the offsets when changing targets.

### Current upgrade contract, 2027-01-01

Kernel implementation `aff55cb161b41be6668079b32db9b8609c7640fa` is the maintained
legacy head. Signed Manager/ksud v3.5.0 is from
`11c5ff88ed5da6dde1ffef055335352a37c36ae6`. Both expose the tested UAPI-7 contract,
including UID snapshots/events. The old UAPI-5 override is removed; optional
preinit/fastbootd behavior is not implemented by changing a number.
`prepare-framework` reads both legacy defines and typed constants and rejects
different kernel/userspace source UAPI versions before creating a candidate.

Import counts and exact artifact hashes are recorded in the current audit. Every import must exist in the measured inventory; runtime load and behavior are checked separately.
New compile-time assertions lock task real_cred/cred/files/nsproxy/seccomp offsets
to `0x678/0x680/0x6c0/0x6e0/0x758`, and the 16-byte seccomp structure's filter at
offset 8. Those values were re-read from the exact vendor driver's DWARF, not
inferred from the upstream kernel release string.

The main v3.5.0 kernel is not a drop-in: direct 4.19 builds fail on modern
`linux/pgtable.h`, file_operations iopoll/remap_file_range, seccomp cache constants
and other APIs. The independent SUSFS main port is now adapted and qualified; its initial rejected hunks were rebased rather than treated as a permanent blocker. Keep the vendor header base and qualify every target-specific hook before advancing it. See the [current audit](AUDIT-2027-01-01.md) and [Windows matrix](WINDOWS-COMPARISON-2027-01-01.md).

### Historical KernelSU upgrade, 2026-11-20

The following records the November decision and is superseded by the contract above.

The selected kernel pin is `e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a`, the current legacy head checked on November 20. Its SELinux locking change applies to this pre-5.10 kernel. The credential-accounting change for 5.14+ and x86-64 alignment change do not apply to this ARM64 4.19 target. [Upstream revision comparison](https://github.com/KernelSU-Next/KernelSU-Next/compare/c81cdf51c3bb606836c6fc9a7cc858053eb0bc62...e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a)

The original two rejected hunks have been rebased. Upstream already uses `READ_ONCE(*filename_user)` for the kernel pointer; the duplicate local change was removed. MuMu still needs fault-capable pathname reads, the correct `execveat` argument slot, late LSM insertion, stack/preemption adaptations and the reboot control hook.

The unresolved import was **`path_umount`**. Upstream's Kbuild backported it into the build source, which cannot add it to MuMu's running Image. The patch omits that backport and selects the existing `ksys_umount` path. All **206** imports in the resulting module match the measured kernel; the preceding published core had 209.

An initial linked build exposed UAPI 6. Released Manager/ksud v3.4.2 requires UAPI 5 exactly and skips module boot stages on a mismatch, despite returning success. The MuMu patch therefore keeps the compatible UAPI 5 contract; the optional new symbol/preinit interfaces are not part of this deployment. The boot script verifies this contract before calling ksud. With that fix, instance 0 completes enforcing startup and runs its modules. Manager and daemon remain the latest signed release, v3.4.2; the kernel source revision is recorded separately from the release version code.


The [January 1 SUSFS assessment](SUSFS-UPGRADE-2027-01-01.md) supersedes the retained-base blocker: maintained main now builds and runs on this measured ABI. See its complete commit ledger for rejected prototypes, active backports and remaining gaps. The local pagemap adapter additionally asserts mm_walk.vma/private at 0x38/0x40 and private pos/len/buffer at 0/4/8, verified against the vendor Image. Re-measure these before any target expansion.
