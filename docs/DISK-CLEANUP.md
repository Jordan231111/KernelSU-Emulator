# MuMu Disk Cleanup

The core bundle supplies the Disk Cleanup client, confined service, policy, init entry and checksums. Install or upgrade the core bundle, then use MuMu's **Data → Clean** control.

## Request handling

MuMu's Android API service invokes its vendor-root executable and sends a fixed `fstrim /data && sync` request with an exit-status suffix. The KernelSU port routes that executable request from the MuMu API process and its Binder-thread children to the cleanup client.

The freestanding ARM64 client requires UID 1000 and accepts only that fixed request. It uses Android-compatible syscalls and sends the operation to `mumu_disk_cleanup`. It accepts no caller-selected path and evaluates no shell text.

## Service permissions

The init service opens `/data`, binds its protected Unix socket and drops to UID/GID 1000 with no supplementary groups. It retains only `CAP_SYS_ADMIN` for FITRIM and runs in the `mumu_disk_cleanup` SELinux domain.

Its seccomp filter permits FITRIM on the pre-opened descriptor and blocks execution, path opens, mounts and forks. `NoNewPrivs=1` and the restricted capability bounding set remain active. The service checks the caller's UID and `system_app` context.

Ordinary apps cannot use the socket. The SUSFS startup rule also hides its late-created inode from filtered app contexts. KernelSU app-root grants remain separate from the fixed cleanup operation.

Cleanup trims the mounted `/data` filesystem. It does not resize the virtual disk or edit a live qcow2 file from the host. Host space reclamation is measured by allocated blocks; a sparse file's logical length can remain unchanged.

## Verification

Check the installation and service state:

```sh
python3 ksu.py verify --instance INDEX --root
```

The verifier checks service readiness, UID, SELinux domain, capabilities and seccomp state. Use the actual native MuMu control to check its UI path.

For regression testing, build the native probes and select a disposable lab:

```sh
bash tests/guest/build-native.sh
python3 tests/guest/qualify_disk_cleanup.py --instance INDEX
```

The suite checks the fixed request, denied callers, invalid/trailing commands, disconnected clients, retained-file hashes and reclaimed host allocation. The diagnostic APK checks socket/path behavior from an ordinary app context. Native UI input and guest protocol tests have separate results in the [production qualification](PRODUCTION-2027-01-01.md).
