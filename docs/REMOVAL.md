# Full removal and recovery

Use a bundle matching the installed core/Manager and the fingerprinted stock system image from **MuMu Pro 1.9.2**. The tool finds the stock image in the installed application resources and checks its full SHA-256 against `profiles/mumu-pro-1.9.2-arm64/restoration.json`. Keep MuMu's launcher open; select the intended instance explicitly.

```sh
python3 ksu.py plan-removal --instance 2 --bundle out/core --stock-defaults
python3 ksu.py uninstall --instance 2 --plan /absolute/path/printed/by/plan-removal/plan.json
```

`plan-removal` stops that instance, verifies installed receipts and file hashes, prepares a separate disk, and prints the plan path. Review the concrete plan before running `uninstall`. Unknown modified files are preserved or rejected; the tool does not substitute invented stock contents or replace the entire system disk with a factory image. The stock image itself is proprietary and is not included in the release ZIP.

The supported procedure restores core/init integration, policy and file contexts, known vendor helpers and defaults, shared-folder and Disk Cleanup integration, and Manager installation state. Runtime files owned by this installation are quarantined under `/data/adb/ksu-removal-<transaction>`. Saved KernelSU grants/features, other modules, application data and unrelated files remain. Manager removal retains its data. SUSFS's prior disabled preference is recorded for a later reinstall. A final cold boot clears both pinned kernel modules and verifies their absence with vendor root off.

`--stock-defaults` is explicit because older installers did not retain every original custom SELinux label or the prior vendor receiver setting. Where exact old state is unavailable, the plan uses fingerprint-verified factory metadata/defaults. It cannot reconstruct lost custom values. Without the required stock material or an accepted installation record, stop and recover those inputs; deleting userdata is not a substitute.

Full stock restoration returns MuMu to its actual factory **SELinux permissive** state. It is distinct from disabling SUSFS while keeping the enforcing KernelSU installation. Reinstall with the matching core bundle, retain/authorize Shell as needed, run `harden-existing` with the matching SUSFS bundle, then `clean-vendor-root` and the four verification commands in the README. Existing saved grants and feature values are reused; a saved disabled SUSFS state remains disabled until explicitly enabled.

Each published removal or hardening-migration transaction retains an original-system disk and hashes in its work directory. If a migration's post-boot checks fail, it stops the instance and restores that checked original disk. Removal phases are resumable after an interrupted owned-runtime cleanup; rerun with the same plan. Never replace a disk while its instance is running, and do not apply a plan to another instance or to a disk changed after preparation.

The January 1 lab cycle exercised install/update, preserved disabled SUSFS, full removal, stock cold boot, reinstall, hardening/vendor cleanup and another cold boot. It compared userdata and unrelated-system canaries, Shell profiles and decoded feature preferences across the cycle. See the [production audit evidence](PRODUCTION-2027-01-01.md). These tests do not reconstruct unrecorded historical custom state or qualify other MuMu versions.
