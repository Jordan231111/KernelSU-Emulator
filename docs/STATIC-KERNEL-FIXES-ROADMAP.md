# Goals and development roadmap: verified static kernel fixes

**Status: planning only.** No static kernel patch has been implemented or qualified by this roadmap. It does not change the supported production profile, launch MuMu, create test instances, or modify the release ZIP.

**My goal is to replace selected, well-understood runtime workarounds with small, reproducible fixes in MuMu's kernel Image, where evidence shows that doing so improves correctness or reduces complexity.** Each fix must preserve the proprietary driver interfaces, real security controls, and the Frida/MuMu workflows already qualified. A static patch is a candidate engineering solution, not an improvement merely because it is static.

The first deliverable should be one justified kernel-function correction with a documented behavioral contract, deterministic application and reversal, proven lab isolation, and regression evidence tied to its exact bytes. Complete vendor source recovery and a newer-kernel port are separate projects.

## 1. Baseline and constraints

| Item | Planning baseline |
| --- | --- |
| Repository | `95d0691af1255f270bc9b43fed35e5bcbdfedcd4`, the pushed and CI-checked audit/modernization change |
| Host and emulator | macOS on Apple Silicon; MuMu Pro 1.9.2 |
| Guest | ARM64 Android 12/API 32; proprietary Linux `4.19.195-android-arm64-gedae1315d023` |
| Stock kernel Image SHA-256 | `a19bc7d813b6ad627faa6683bfb928e45e36b53e25afb2ef3c257817f7bd73fc` |
| Measured vaddress driver SHA-256 | `b72640447fe408b65fe63e5bca4058a927ff828aa68ce1c42f537077748ad0cd` |
| Qualified KernelSU module SHA-256 | `2dc30c78f53c92f98f5202ad8ed9f4429cf6dada1ab24ee2621c8c8e742444a5` |
| Qualified SUSFS module SHA-256 | `8206d93b58e9952dce81510fa2876d298e2dde831b60146633579bf4a53431e8` |
| Public source reference | Android common `f931d3c324845b1be4337d27b565351fb581f206`, a validated header/layout basis, not a complete MuMu source reconstruction |
| Source availability | Vendor source is not assumed. Recover only the behavior and interfaces necessary for each selected correction |
| Existing instances | Original instances 0 and 1 are preserved and stopped. The previous audit labs were deleted; future experiments need new disposable labs with recorded identities |

The [production qualification](PRODUCTION-2027-01-01.md), [architecture](ARCHITECTURE.md), [porting notes](PORTING.md), and [artifact-bound evidence](audit-2027-01-01/production/evidence.json) are the starting references. Their results establish the existing module-based implementation, not the behavior of a future patched Image.

Work assumes appropriate authorization for the specific vendor-binary investigation and modifications. Record that scope before implementation; this document does not assert that vendor permission has already been received. Keep vendor binaries local by default and preserve the repository's existing separation between patch recipes and proprietary payloads.

## 2. Outcomes I want

- Correct a demonstrated defect at its original kernel implementation where practical.
- Remove the corresponding runtime interception only after the static replacement is independently verified.
- Preserve the current ARM64 ABI, driver behavior, Manager/ksud contract and saved settings.
- Preserve real SELinux enforcement, app seccomp, current authorization checks and truthful failure reporting.
- Make every patch reproducible, reviewable, narrowly versioned and reversible without resetting userdata.
- Demonstrate the benefit: fewer required hooks or less special-case code, equivalent or better behavior, and no measured regression in the supported workload.
- Retain the existing production stack whenever a proposed static fix has a worse maintenance or correctness tradeoff.

Success is not defined as the number of patched functions. One proven correction is a useful first release. A booting Image, a changed version label, a capability flag, or a successful decompilation is not sufficient evidence.

## 3. Scope boundaries

The initial project targets selected functions in the exact supported Image. Proprietary drivers stay byte-identical unless a separate, demonstrated driver defect makes a driver change necessary.

The initial project does not include a Linux 6.x migration, full source-tree recovery, ARM32 support, a wholesale built-in KernelSU/SUSFS conversion, arbitrary late-module concealment, or a promise of universal root hiding or attestation compatibility. It also does not move already-fixed Frida, Java, RMS, Medusa, init-script or shared-folder-helper bugs into the kernel.

Use a supported boot/loading path and any required valid signing or provisioning. Disabling integrity or signature verification, or investigating ways around cryptographic protections, is outside this roadmap. If the available loading path cannot accept an authorized modified Image while preserving those requirements, record that as a feasibility blocker.

## 4. Candidate queue

| ID / priority | Candidate | Existing evidence and expected benefit | Decision required before implementation |
| --- | --- | --- | --- |
| S01 / first | Correct `policydb_write` export of Android's netlink-route configuration flag | The audit reproduced loss of the flag during export. The current core repairs the output through a return probe. A native correction could retire that export probe | Reconstruct the actual serializer, its input state, output-buffer progression, header fields and error paths. Determine whether a small static change preserves the complete contract |
| S02 / conditional | Preserve the required platform restriction across relevant policy parsing/reloads | The current `policydb_read` adapter preserves an already-active restriction when an input omits the flag, including inputs rewritten by generic userspace editors | Establish whether the missing information originates in the kernel parser, a userspace editor, or both. This may be a policy-semantics decision rather than a parser bug. Assess the smallest correction independently of S01 |
| S03 / later | Another specific vendor-kernel defect with an existing runtime workaround | No additional static target is selected by this document | Require a reproduced failure, measured function contract, affected callers and a regression test before adding it to the implementation queue |
| D01 / deferred | A proprietary-driver correction | No driver defect requiring a change was established by the completed audit | Keep the driver unchanged. Open a separate candidate only if evidence places the failure in the driver or its interface |
| Excluded from the first release | Optional uname/proc spoofing expansion or broad VFS access-policy changes | Default identity is already consistent. Optional SUSFS behavior is not automatically a vendor-kernel defect | Treat these as separate feature decisions with wider semantic and compatibility consequences |

S01 and S02 are grounded in [the current runtime adapter](../patches/kernelsu-mumu-policy-roundtrip.patch), [the policy regression suite](../tests/guest/qualify_policy_roundtrip.py), and [its final results](audit-2027-01-01/production/policy-roundtrip.json).

For S01, serialize the actual policy state; do not force a constant “protected” value into every export. Preserve other flags, format/version handling, endianness, output lengths and failure behavior. A correct export alone does not prevent another userspace component from subsequently discarding that information.

## 5. Development milestones

### M0 — Establish an isolated boot and recovery path

**Work:** map how MuMu selects its kernel, drivers, system disk and userdata. Determine which resources are global to the application and which can be selected for one lab. Identify an authorized mechanism for loading a candidate Image without changing the resources used by instances 0 and 1.

A copied application bundle is not automatically isolated: it may still use the same settings, instance registry or data directories. Do not assume an undocumented kernel-selection option exists. If only a global resource replacement is available, solve test-environment isolation first rather than treating stopped primary instances as protection against future accidental use.

Create an ownership record for any future lab: its actual instance ID, bundle path, selected boot artifacts and associated scratch directory. Prove recovery with the unchanged stock Image before testing modified bytes. Recovery must work from the host when Android/ADB cannot boot.

**Deliverable:** a read-only loader map, a verified isolation procedure, and a stock recovery procedure.

**Exit gate:** the experiment cannot redirect, overwrite or later boot a primary instance with the candidate; restoration has been exercised without a userdata reset. No static-patch implementation proceeds without this gate.

### M1 — Freeze and reproduce the comparison baseline

**Work:** verify the Image, configuration and driver fingerprints against the recorded baseline. Preserve the stock inputs and the qualified module-based bundle. Record the public source reference, tool versions, selected interpreters and relevant build configuration.

Rebuild diagnostic fixtures from maintained source when needed; the old compiled probes and lab signing keys were intentionally removed during cleanup. Capture a fresh control run in the new lab. Confirm the policy failure being targeted can be distinguished from behavior supplied by the existing workaround.

**Deliverable:** a baseline manifest and a minimal reproducer with explicit expected results for the broken and corrected paths.

**Exit gate:** the failure is reproducible on the stated control configuration, and the current production workaround passes the corresponding positive case.

### M2 — Reconstruct the selected function's contract

**Work:** use disassembly, decompilation, public-source comparison and existing measured layouts to describe S01's actual behavior. Record function boundaries, callers, input/output objects, relevant state, ownership, locking assumptions and all return paths.

Distinguish Image file offsets, analysis virtual addresses and runtime addresses. Establish their relationship instead of assuming they are interchangeable. Cross-check critical instruction decoding and control flow with a second independent method. Treat decompiler pseudocode and function-name matches as leads, not proof.

Inspect the actual ARM64 calling convention, stack alignment, preserved registers, flag dependencies, PC-relative references and relevant relocation/exception metadata. Reconfirm applicable protection/configuration assumptions on this exact binary; do not transplant x86 or newer-kernel assumptions.

**Deliverable:** one patch dossier containing the observed defect, reconstructed contract, immutable evidence references, candidate edit locations and unresolved questions.

**Exit gate:** every affected path has a stated expected result, and no unresolved assumption could change the safety or meaning of the proposed edit. Otherwise continue investigation or decline the candidate.

### M3 — Implement deterministic offline patching

**Work:** implement the smallest justified correction against a copy of the stock Image. Prefer a change that does not require relocating a function or adding executable storage. If relocation or additional code is necessary, document and verify that larger design separately. Padding-looking bytes are not proof of free space.

The patch application tool must verify the exact supported input hash, format, architecture, declared original bytes and surrounding function context before writing. It must refuse ambiguous matches, unsupported Images, partially modified inputs and incompatible drivers. It must leave the input untouched and publish a separate output atomically.

Record all changed ranges, the original and replacement bytes, and the complete output hash. Disassemble the result and verify that changes are confined to the declared ranges. Applying the recipe to the same original must reproduce the same output bytes. Already-patched input must be identified explicitly, without applying the change twice.

**Deliverable:** a maintained patch recipe, a manifest, deterministic application/reversal tooling, and meaningful negative-input tests.

**Exit gate:** the output is reproducible; wrong or damaged inputs fail before publication; reversal produces the exact original hash. No runtime or performance claim follows from this offline gate.

### M4 — Prove the static fix independently of the hook

Use controlled configurations that differ only where the experiment requires it:

| Configuration | Kernel Image | Export adapter | Reader adapter | Purpose |
| --- | --- | --- | --- | --- |
| A | Stock | Current production adapter | Current production adapter | Qualified behavioral reference |
| B | Stock | Disabled in a reviewed experimental core | Retained | Reproduce the missing export flag without confusing it with reader-side protection |
| C | S01 candidate | Disabled in the matching experimental core | Retained | Prove that the static writer correction supplies the export behavior |
| Additional S02 configurations | Declared separately | Fixed and held constant | Explicitly varied | Assess parsing/reload semantics without attributing reader behavior to S01 |

The existing policy suite assumes the full production guard. Extend it to express these configurations and their different expected outcomes; do not weaken assertions until all configurations appear to pass.

Verify which Image actually booted. A configured filename or unchanged `uname` is insufficient: combine loader provenance with a read-only check of the relevant runtime implementation or comparably strong evidence. Keep other instrumentation identical and recorded. The export hook must not silently correct C's output and conceal a failed patch.

A patched Image needs a separate candidate identity and an explicit adapter-selection contract. Do not simply overwrite the original profile's hash or relax fingerprint checks globally. Teach validation to identify the actual selected boot artifact, including when the application resource remains stock but a lab uses another supported boot source.

**Deliverable:** A/B/C evidence tied to Image, core and driver hashes, with proof of adapter state.

**Exit gate:** B exhibits the export defect, C corrects it without the export hook, and C preserves A's required security and compatibility behavior. Retiring the reader adapter requires its own evidence.

### M5 — Qualify security, lifecycle and actual workloads

**Work:** run the regression matrix below against the final candidate combination, including rebuilt matching core/SUSFS bundles where their recipe or adapter selection changes. Record results as passed, failed, unavailable or inapplicable, with reasons.

**Initial qualification targets:** at least 10 cold boots, 5 framework restarts, 100 policy export/reload iterations and repeated concurrent-export batches. Retain the current 8-worker/24-request export case, accounting for legitimate Linux 4.19 `EBUSY` rather than treating it as data corruption. Run applicable security and Frida cases with Shell SU ADB Only both On and Off. These are proposed acceptance targets, not completed results or a statistical guarantee.

**Deliverable:** a reproducible results manifest, failure records and a comparison with the qualified baseline.

**Exit gate:** all required cases pass on the final hashes; unresolved failures are investigated or the candidate is held. An unavailable mandatory check blocks promotion instead of becoming an assumed pass.

### M6 — Demonstrate a maintenance benefit

**Work:** compare the static correction with the existing workaround. Count which runtime hooks and special-case paths can actually be removed. Review startup dependencies, failure reporting, recovery requirements and the effort needed to requalify another vendor Image.

Measure performance only if it is part of the claim, using the same workload and configuration, repeated samples and reported variation. Do not infer a speedup from the absence of a probe. Keep retained compatibility paths explicit; avoid two mechanisms owning the same correction accidentally.

**Deliverable:** a short adoption decision: promote, revise, or retain the runtime workaround, supported by behavior and maintenance evidence.

**Exit gate:** a concrete benefit is demonstrated without sacrificing security, compatibility or recoverability. If it is not, keeping the existing implementation is a valid outcome.

### M7 — Deliver, restore and clean up

**Work:** integrate only approved candidates into a separately identified profile and matched bundle recipe. Provide application, verification and restoration workflows that check the selected instance and exact artifact identities. Distinguish original-image validation from candidate-image validation.

Exercise stock → candidate → restored stock → candidate again, including a host-driven recovery when guest checks are unavailable. Test migration from the existing module-based installation while preserving user preferences. A future MuMu update is unsupported until its bytes and interfaces are requalified; do not pattern-patch a merely similar build.

Distribute the maintained recipes, manifests, corresponding project source and permitted evidence. Keep proprietary Image/driver binaries out of the repository by default. Update compatibility and recovery instructions to describe observed behavior.

After qualification, remove owned disposable instances, temporary binaries, captures, dumps, obsolete candidates and completed lab rollback copies. Retain the necessary recovery material until recovery is no longer needed, then keep only the selected release, reproducible source and curated evidence. Preserve unrelated work and leave MuMu stopped.

**Deliverable:** a qualified static-fix release or a documented decision not to adopt it, plus a verified cleanup record.

**Exit gate:** the delivered payload matches the tested hashes, restoration is proven, and the original instances and unrelated settings remain preserved.

## 6. Required regression matrix

| Area | Evidence required before promotion |
| --- | --- |
| Patch integrity | Correct stock input; wrong Image/driver rejected; truncated or partially modified input rejected; repeated application handled explicitly; exact original restored |
| Boot identity | Selected boot source and actual running implementation established; intended adapters active/inactive; no accidental coverage by the old export probe |
| Policy export | Actual flag preserved; other flags, valid format, output length and return behavior retained; complete concurrent exports or expected `EBUSY` |
| Policy reload | Normal round trip preserves intended rules and restrictions; omitted-bit inputs assessed according to the declared reader configuration; equivalent policy semantics compared independently of serialization bytes |
| SELinux | Real enforcement and ordinary-app denied-file/netlink behavior retained; no synthetic denial result or new permissive app domain used to pass the test |
| KernelSU/seccomp | Manager, ordinary, granted and revoked contexts; retained-FD authorization; real seccomp/SIGSYS; restart after grant/revocation; existing root helpers handled explicitly |
| Lifecycle | Cold boots, framework restarts, repeated policy edits, daemon startup/replacement and failure reporting; no kernel warnings, deadlocks or unexplained service failures |
| Driver/native MuMu | Driver load and operation, graphics/media, mouse/keyboard, Recent Apps/Clear All, native APK installation, shared folders and Disk Cleanup; input routes labeled accurately |
| Filesystem identity | Relevant device/inode/statfs, mount and FD observations remain consistent across Zygote, apps and root; investigate differences rather than accepting a cosmetic match |
| Frida | Five original suites, Stalker, controlled and overlapping fork cases, server restart/reconnect and background operation; preserve the qualified host bridge and compatibility repairs |
| Gadget/companions | Server-free Gadget/Zygisk route, configuration restoration, CLI/helpers, DEXDump output validation and applicable Medusa/RMS, objection, r2frida and QBDI workflows |
| Archero | Owned disposable lab, correct stock/split/module identities, startup/rendering, initialized Unity/IL2CPP, read-only diagnostic agent and reversible off/on/restored visual checks |
| Recovery and preservation | Host recovery without a running guest; stock restoration; unchanged unrelated files and saved settings; no userdata reset as a recovery shortcut |

Start from maintained [guest qualification sources](../tests/guest/README.md), especially [policy round trips](../tests/guest/qualify_policy_roundtrip.py), [framework restart](../tests/guest/qualify_framework_restart.py), [revocation](../tests/guest/qualify_revocation.py), [Frida fork](../tests/guest/qualify_frida_fork.py), [Stalker](../tests/guest/qualify_frida_stalker.py), and [removal](../tests/guest/qualify_removal.py). Test harness changes must preserve explicit target selection and use distinct output paths.

The existing system-disk removal procedure does not by itself prove recovery of a modified kernel boot artifact. Add and qualify that restoration path separately. Retain the distinction between native Mac controls and ADB input; if a required native action cannot be automated, identify the exact minimal manual action rather than substituting ADB evidence silently.

## 7. Tooling and evidence discipline

Use the existing `RE_TOOLS_INVENTORY.md` as a discovery aid, then verify the selected executable, version, license availability and environment before use. Inventory entries are claims to check, not instructions to execute automatically. No tool installation or upgrade is required merely to adopt this roadmap.

| Role | Existing inventory-listed starting points | Boundary |
| --- | --- | --- |
| ARM64 reconstruction | IDA/Hex-Rays; Ghidra or Binary Ninja for an independent view | Agree on behavior and boundaries, not just similar pseudocode |
| Source/binary comparison | Diaphora or BinDiff, with matched public-source builds where useful | Similarity scores do not establish ABI or semantic equivalence |
| Independent inspection | LLVM object/disassembly/DWARF tools; radare2 or Rizin | Identify the real input format and address mapping first; a flat Image is not automatically a normal ELF |
| Narrow offline experiments | Existing isolated Capstone/Unicorn tooling where appropriate | Instruction-level experiments do not model Linux concurrency, MMU state, drivers or complete kernel behavior |
| Guest qualification | Existing ADB, native diagnostics and qualified Frida environments | Android `lldb-server` and userspace Frida are not substitutes for a supported kernel-debugging mechanism |

Each candidate's manifest should contain its ID and status, input and output hashes, source-reference commits, toolchain versions, changed ranges and preimages, semantic purpose, adapter-selection requirements, driver/ABI assumptions, test report hashes, restoration procedure and remaining limits. Keep a complete record of failed or rejected candidates as compact evidence without retaining every temporary binary.

Each runtime report should bind the Image, driver, core, SUSFS, ksud, policy, Frida runtime, Java bridge and relevant APK/module hashes to the lab identity, boot ID, settings and observed outcome. Record what could not be measured. Compilation, matching release strings and declared features cannot substitute for these observations.

## 8. Completion checklist

- [x] A qualified module-based baseline and its evidence exist at the reference commit.
- [x] The policy-export defect is documented as the first candidate.
- [ ] Vendor-specific implementation scope and required inputs are recorded.
- [ ] Isolated candidate loading and host recovery are demonstrated.
- [ ] S01's actual function contract and edit feasibility are established.
- [ ] Deterministic patch application, refusal cases and exact reversal pass.
- [ ] A/B/C comparison proves the static correction independently of the export hook.
- [ ] The final candidate passes security, native MuMu, lifecycle and workload qualification.
- [ ] A measured correctness or maintenance benefit justifies adoption.
- [ ] Matching profiles, bundles, documentation and restoration workflows are delivered.
- [ ] Owned lab instances and task scratch files are removed; original instances and unrelated work are preserved.

**Next development action:** complete M0's read-only loader/isolation map and M2's initial S01 reconstruction dossier. The first implementation decision is whether that documented serializer correction can be made and tested safely on this exact Image. No broader kernel rewrite is assumed or scheduled, and no calendar estimate is credible until those two questions are resolved.
