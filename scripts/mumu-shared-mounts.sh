#!/system/bin/sh
# Called synchronously by init after the hardening labels are ready.
set -eu
setprop sys.ksu_mumu.shared_ready 0
setprop sys.ksu_mumu.shared_status starting
finish() {
    code=$?
    trap - EXIT
    if [ "$code" -ne 0 ]; then
        setprop sys.ksu_mumu.shared_ready 0 || :
        setprop sys.ksu_mumu.shared_status "failed:$code" || :
    fi
    exit "$code"
}
trap finish EXIT
mkdir -p /data/adb/ksu-emulator
exec >>/data/adb/ksu-emulator/shared-mounts.log 2>&1
base=/system/etc/ksu-emulator
/system/bin/runcon u:r:mumu_shared_setup:s0 "$base/mumu-shared-mounts" </dev/null
for tag in MuMu12Shared global_shared private_shared; do
    context=u:object_r:mumu_shared_file:s0
    [ "$tag" != private_shared ] || context=u:object_r:mumu_private_shared_file:s0
    # An existing unrelated 9p mount is not proof of the intended share.
    awk -v tag="$tag" -v context="$context" '$1 == tag && $2 == "/mnt/shared/" tag && $3 == "9p" &&
        $4 ~ /(^|,)nosuid(,|$)/ && $4 ~ /(^|,)nodev(,|$)/ && $4 ~ /(^|,)noexec(,|$)/ &&
        $4 ~ /(^|,)fscontext=u:object_r:mumu_shared_fs:s0(,|$)/ &&
        $4 ~ ("(^|,)context=" context "(,|$)") { found=1 }
        END { exit !found }' /proc/mounts || exit 29
done
setprop sys.ksu_mumu.shared_ready 1
setprop sys.ksu_mumu.shared_status ready
echo 'MuMu shared folders ready'
