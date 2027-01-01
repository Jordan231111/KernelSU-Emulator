# Adding an emulator profile

A profile must describe a measured kernel, not just an Android version or product name.

1. Collect `uname -r`, `uname -v`, CPU architecture, `/proc/config.gz`, module metadata, and the boot layout. Use `probe` before making changes. Keep device identifiers and personal filesystem data out of committed reports.
2. Identify the kernel source base and compare structure layouts with vendor DWARF/BTF where available. A matching release string alone is insufficient. Recover actual field offsets before loading a module.
3. Compile against the target configuration. Inspect undefined symbols, function prototypes, structure sizes, stack-protector behavior, and module versioning/signatures. Reject missing symbols and references into freed init code.
4. Test on the explicitly selected emulator instance. Prove the KernelSU control API and an allowed non-root UID becoming root. Prove a denied UID stays denied with vendor root disabled.
5. Verify manager authentication, ordinary shell execution, `execveat`, cold boots, boot scripts, and failure reporting. Test graphics and Android startup after the kernel integration. Known hardening migration and removal use verified working copies and retained original-system rollback images. Unknown file changes must fail closed; userdata must not be reset.
6. Add immutable source revisions and SHA-256 checksums. Extend the profile loader and build script's explicit target list only after those tests pass. Extend the build recipe and qualify runtime behavior for each additional target.

For a modern GKI target, investigate the upstream module and KMI path first. For a vendor non-GKI target, retaining its kernel can preserve emulator drivers, but requires measured ABI compatibility. A replacement kernel needs compatible vendor interfaces and a supported boot path. Those interfaces require either matching source or sufficient binary reconstruction and independent qualification.

The current MuMu profile uses a Docker Linux toolchain and an Android common source base. Its build-time structure padding matches that measured kernel; remeasure the offsets when changing targets.

## Kernel and userspace contract

Kernel implementation `aff55cb161b41be6668079b32db9b8609c7640fa` is the maintained
legacy head. Signed Manager/ksud v3.5.0 is from
`11c5ff88ed5da6dde1ffef055335352a37c36ae6`. Both expose the tested UAPI-7 contract,
including UID snapshots/events. Optional preinit and fastbootd behavior are outside this port.
`prepare-framework` reads both legacy defines and typed constants and rejects
different kernel/userspace source UAPI versions before creating a candidate.

Import counts and artifact hashes are listed in the production qualification. Every import must exist in the measured inventory; runtime load and behavior are checked separately.
Compile-time assertions lock task real_cred/cred/files/nsproxy/seccomp offsets
to `0x678/0x680/0x6c0/0x6e0/0x758`, and the 16-byte seccomp structure's filter at
offset 8. Those values were re-read from the exact vendor driver's DWARF, not
inferred from the upstream kernel release string.

The main v3.5.0 kernel is not a drop-in: direct 4.19 builds fail on modern
`linux/pgtable.h`, file_operations iopoll/remap_file_range, seccomp cache constants
and other APIs. The independent SUSFS main port supplies the measured 4.19 adaptations. Keep the vendor header base and qualify every target-specific hook before advancing it. See the [production qualification](PRODUCTION-2027-01-01.md) and [Windows matrix](WINDOWS-COMPARISON-2027-01-01.md).

The [SUSFS assessment](SUSFS-UPGRADE-2027-01-01.md) lists applicable backports and feature boundaries. The pagemap adapter asserts `mm_walk.vma/private` at `0x38/0x40` and private `pos/len/buffer` at `0/4/8`, measured against the vendor Image. Remeasure these for another target.

Selected static Image changes follow the [static-kernel-fix roadmap](STATIC-KERNEL-FIXES-ROADMAP.md), including isolated loading, exact preimage checks and host-driven restoration.
