# Frida on MuMu

The [January 1 qualification](FRIDA-PRODUCTION-2027-01-01.md) exercises the installed Frida ecosystem on the upgraded MuMu core/SUSFS in isolated labs, with Shell restrictions On and Off. Original instances 0 and 1 were inspected read-only and remain unchanged. The report distinguishes diagnostic-app results, actual Archero 8.5.1/Vector/module behavior, server and Gadget routes, companion tools and remaining limitations. Earlier reports remain historical.

Use undetected-frida **17.32.3** for the client, server, Gadget and inject binaries,
with **frida-tools 14.13.2**. The primary Python and isolated IL2CPP CLI environment
use the same versions and host compatibility repairs. The local inventory is
`~/Documents/temp/RE_TOOLS_INVENTORY.md`.

## Device setup and Gadget

Set `RE_ANDROID_SERIAL` from `adb devices -l` and `RE_TARGET_APP` to the Android
package identifier. Connect TCP devices with `adb connect "$RE_ANDROID_SERIAL"`.
MuMu's ADB port can change after restart. Set
`RE_FRIDA_SCRIPTS="$HOME/Documents/KernelSU-Emulator/scripts"` for the examples below.

Instance 0 already has `/data/local/tmp/uf-server`. A normal emulator restart
preserves this file and its permissions but stops its process. Reconnect to the
current ADB port and start the server again; the inventory's Everyday use block
does both and installs the binary only when missing or non-executable. Repeating
that block reuses the running server. A userdata reset requires installation again.
To deploy or replace it from the matching ARM64 kit:

    adb devices -l
    adb -s "$RE_ANDROID_SERIAL" push "$HOME/Documents/temp/undetected-frida-17.32.3/undetected-frida-server-17.32.3-android-arm64" /data/local/tmp/uf-server.new
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'pkill -TERM -x uf-server || true; for delay in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do pidof uf-server >/dev/null || exit 0; sleep 1; done; echo Server-shutdown-timed-out >&2; exit 1'" &&
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'chmod 755 /data/local/tmp/uf-server.new && mv /data/local/tmp/uf-server.new /data/local/tmp/uf-server'" &&
    adb -s "$RE_ANDROID_SERIAL" shell "su -c '/data/local/tmp/uf-server -D </dev/null >/dev/null 2>&1'"
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'ps -A -o USER,PID,NAME,ARGS | grep [u]f-server'"

Run the server as root through the quoted `su -c` commands; remove `-D` and the
output redirection when diagnosing startup errors. The kit also contains ARM binaries, but this measured MuMu guest supports only ARM64 execution. No ARM32-only native requirement was found in the installed apps. Those files do not establish ARM32 guest support.

The device source is
`~/Tools/RE/zygisk/undetected-frida-17.32.3`, with its ELF/library-discovery, ARM64 Stalker syscall-restart, and fork session-ownership corrections. The local build and both runtime patches are also recorded under `patches/`; the source branch alone does not include uncommitted local repairs. Rebuild using
`~/Tools/RE/zygisk/undetected-frida-17.32.3/compat/build-android.sh [arm|arm64]`.

### Zygisk Gadget fallback

When replacing installed Gadget binaries directly, restore root ownership and
`u:object_r:system_file:s0` on `libgadget.so` and `libgadget32.so` after the move;
ADB-pushed files otherwise keep `shell_data_file` and SELinux rejects executable
mapping in an app. Keep mode 0644 and SELinux enforcing.

Use the matching kit ZIP, `undetected-frida-zygisk-17.32.3-v1.9.0.zip`, when server
injection fails. KernelSU installation: `adb -s "$RE_ANDROID_SERIAL" shell "su -c '/data/adb/ksu/bin/ksud module install /data/local/tmp/uf-zygisk.zip'"` after pushing that ZIP to `/data/local/tmp/uf-zygisk.zip`; reboot once after installation.

[ZygiskFrida](https://github.com/lico-n/ZygiskFrida/blob/v1.9.0/docs/advanced_config.md)
reads `/data/local/tmp/re.zyg.fri/config.json`. Merge an entry for `RE_TARGET_APP`
into its `targets` array; use `enabled: true`, `start_up_delay_ms: 0`,
`injected_libraries: [{"path":"/data/local/tmp/re.zyg.fri/libgadget.so"}]`, and
`child_gating: {"enabled":false,"mode":"freeze","injected_libraries":[]}`.
All three child-gating fields are required even when disabled.
[Gadget](https://frida.re/docs/gadget/) separately reads
`/data/local/tmp/re.zyg.fri/libgadget.config.so`:
`{"interaction":{"type":"listen","address":"127.0.0.1","port":27043,"on_load":"resume"},"runtime":"qjs"}`.
The kit's `libgadget32.so` is not qualified on this ARM64-only guest. `on_load: wait` blocks startup until the Gadget is attached and resumed; its spawn identifier is `re.frida.Gadget`.
Apply the two prepared JSON files and restart only the target:

    adb -s "$RE_ANDROID_SERIAL" shell -T "su -c 'cat > /data/local/tmp/re.zyg.fri/config.json'" < config.json
    adb -s "$RE_ANDROID_SERIAL" shell -T "su -c 'cat > /data/local/tmp/re.zyg.fri/libgadget.config.so'" < libgadget.config.so
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'chmod 644 /data/local/tmp/re.zyg.fri/config.json /data/local/tmp/re.zyg.fri/libgadget.config.so'"
    adb -s "$RE_ANDROID_SERIAL" shell am force-stop "$RE_TARGET_APP"
    RE_ACTIVITY=$(adb -s "$RE_ANDROID_SERIAL" shell cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$RE_TARGET_APP" | tr -d '\r' | tail -n 1)
    adb -s "$RE_ANDROID_SERIAL" shell am start -W -n "$RE_ACTIVITY"
    adb -s "$RE_ANDROID_SERIAL" forward tcp:27053 tcp:27043
    frida-ps -H 127.0.0.1:27053
    frida -H 127.0.0.1:27053 -n Gadget --runtime=qjs -l "$RE_FRIDA_SCRIPTS/frida-android-init.js" -l script.js
    frida-trace -H 127.0.0.1:27053 -n Gadget -S "$RE_FRIDA_SCRIPTS/frida-android-init.js" -i 'libc.so!getaddrinfo' -j 'android.os.SystemClock!uptimeMillis'
    frida -H 127.0.0.1:27053 -n Gadget -q -e 'Process.enumerateThreads().map(t => ({id:t.id,name:t.name}))'
    frida-itrace -H 127.0.0.1:27053 -n Gadget -t "$RE_APP_TID" -o trace.itrace
    frida-il2cpp-bridge -H 127.0.0.1:27053 -n Gadget dump --out-dir dumps

For Python use `frida.get_device_manager().add_remote_device("127.0.0.1:27053")`.
The Gadget endpoint lists only its own process. Set `RE_APP_TID` from the thread
list to an application thread; exclude the agent's GumJS loop. Allow localhost
replies when using per-UID outbound firewall rules. Change the target's `enabled` to `false`
and restart it to disable injection. A successful attach does not establish that
the target permits sustained instrumentation.

## Loading the MuMu Java bridge from Python

The REPL and tracer use the locally patched `frida-tools` bridge. A separately
bundled npm `frida-java-bridge` does not inherit those changes. With an attached
`session`, load the installed bridge explicitly before a standalone agent:

```python
from pathlib import Path
import frida_tools

bridge = (Path(frida_tools.__file__).parent / "bridges/java.js").read_text()
source = bridge + "\nglobalThis.Java = bridge;\n" + Path("agent.js").read_text()
script = session.create_script(source, runtime="qjs")
script.load()
```

For portable agents, import `Java` from the project's `frida-java-bridge` npm
dependency and build with `frida-compile agent.ts -o agent.js`; qualify that
bridge's ART support separately. Current API syntax uses
`Process.getModuleByName(...).getExportByName(...)`, pointer read/write methods
and array-returning `Process.enumerateModules()`.

## NeoZygisk compatibility

The maintained source checkout is
`~/Tools/RE/zygisk/NeoZygisk-frida-compat-pr182-2.4-298`. Its directory name is a
historical label, not proof of the installed loader's revision. The January 1
audit recorded source HEAD `447ef82` plus seven existing local modifications.
That source builds with NDK `30.0.16248370`; its retained README's r27c instruction
is stale. The isolated rebuild differs from the installed binary and was not
substituted for it. This checkout's origin points to another local checkout;
the public maintenance branch is linked below.

The actual loader copied read-only into the labs identifies as
`v2.4 (301-cc0bbba-frida-compat-pr182)`; its `lib64/libzygisk.so` SHA-256 is
`675083ef67fab4ccf023f2ccba1603c2d1452e08f2c7e9aa83812afe71829551`.
`patches/neozygisk-frida-compat.patch` records the reviewed compatibility changes
against the stated upstream base. Preserve the mutable-map, executable-page and
reused-source-mapping protections; their ownership and permission corrections
are distinct. The [production qualification](FRIDA-PRODUCTION-2027-01-01.md)
records the tested binary/configuration, with real SELinux enforcement and AVC
spoofing Off. It does not establish full source-to-binary reproducibility or
complete trace invisibility for the separate NeoZygisk repository.

## Reproducible corrections

These branches contain the upstream bases and previously published repairs; the current runtime additions are local and included as patches in this repository:

- [Frida 17.32.3 build and compatibility scripts](https://github.com/Jordan231111/undetected-frida/tree/mumu-frida-17.32.3/compat).
- [FRIDA-DEXDump compatibility fixes](https://github.com/Jordan231111/frida-dexdump/tree/frida-17-maintenance).
- [NeoZygisk compatibility loader and NDK 30 build](https://github.com/Jordan231111/NeoZygisk/tree/frida-compat).


After reinstalling Frida 17.32.3 / tools 14.13.2, run these from this repository
with the Python belonging to the existing Frida environment:

```sh
RE_FRIDA_PYTHON=/opt/homebrew/opt/python@3.11/bin/python3.11
"$RE_FRIDA_PYTHON" "$HOME/Tools/RE/zygisk/undetected-frida-17.32.3/compat/fix-frida-tools.py"
"$RE_FRIDA_PYTHON" scripts/fix-frida-java-bridge.py
"$RE_FRIDA_PYTHON" scripts/fix-frida-file-watch.py
"$RE_FRIDA_PYTHON" scripts/fix-frida-join.py
```

For the existing IL2CPP CLI environment, set `RE_FRIDA_PYTHON` to `~/Tools/RE/venvs/frida-il2cpp-bridge-0.14.0/bin/python` instead. The maintained Medusa environment now uses the same repaired 17.32.3/tools 14.13.2 stack; its Python is `~/Tools/RE/android/medusa/.venv/bin/python`. DEXDump has a separate launcher/environment and imports the qualified primary tools. Verify each selected interpreter; a PATH version check does not qualify all environments.
The repair scripts check the tools version and qualified original
source before editing. They preserve the other installed compatibility changes.
These repair host tools; installing KernelSU alone does not apply them.

The Java correction supplies the missing API-32 ARM64 Instrumentation offset
`0x150`, measured from MuMu's actual `EnableDeoptimization` instructions and
cross-checked against Android 12/12L source. It holds ART's mutator lock through
the bridge's existing suspend/resume helper during deoptimization and method
patch teardown. The final correction also guards inherited raw-fork destructors
using libc getpid while preserving parent-process cleanup. The current qualified
bridge SHA-256 is
`7050f05ab4f1c52573673727e62f2cbc7e0fd8e5def52fcd18fd90bbd18a8f2f`.
The earlier `0d634…` bridge established the API-32/deoptimization correction,
including the historical Epic Conquest 2 result; final diagnostic and Archero
results are separately identified in the production qualification.

Hot Java tracing uses `scripts/frida-android-init.js` before installing hooks.
Deoptimization prevents optimized callers from retaining stale hook paths after
unload. It affects only the instrumented process, and a process restart clears
that state. Native trace hooks call the original implementation. The lifecycle test repeatedly unloads Choreographer frame hooks while its selected
application continues rendering.

The macOS REPL/tracer file monitor did not deliver live changes reliably. Its
replacement checks metadata for explicitly watched files with one shared worker
every 0.5 seconds. Live trace-handler reload and compiler watch were exercised;
no guest filesystem permissions or app configuration change.

The instruction tracer also uses the ARM64 `dmb ish` mnemonic with a compiler
memory clobber; the current CModule compiler rejects its former `.int` spelling.
`compat/fix-frida-tools.py` carries this correction with the existing tracer fixes.

r2frida 6.2.6 uses the Frida 17.32.3 macOS ARM64 devkit.
`patches/r2frida-6.2.6-info.patch` keeps the module-base and JNI-environment flags
separate.
To reproduce in `~/.local/share/radare2/r2pm/git/r2frida`, apply the patch, run
`make config.h`, `make -j4`, and `make user-install`. No new checkout is needed.

## Runtime requirements

- Use a terminal or PTY for interactive, asynchronous CLI tracing.
- Use `frida-trace` for native and Java function calls on this MuMu kernel.
  `frida-strace` remains unavailable: its BPF CO-RE/ring-buffer implementation needs runtime BTF and newer facilities absent from this 4.19 guest. The kernel does have BPF/syscall tracing support; saying it has no BPF would be incorrect.
- `frida-discover` now completes on both the native fixture and Java renderer. The ARM64 correction handles traced restartable blocking syscalls through Stalker's normal departure path. Tests require clean unload while pipe/futex waits remain blocked, followed by correct syscall results and preserved registers/flags. Linux may interrupt a nonrestartable epoll wait across ptrace; callers must handle EINTR.
- Controlled native child gating and the owned Java child-gating case passed with both Shell settings. This supersedes the historical blanket failure for that fixture, not a promise for arbitrary apps. Leave child gating off unless needed and qualify the target's fork/lifecycle behavior. Ordinary app spawn/resume uses `-f`.
- Select an application thread for `frida-itrace`. A GumJS event-loop thread is
  unsuitable as the instruction-trace target.
- An IL2CPP target must finish Unity initialization before metadata operations.

## Testing the installation

Build and install the repository's diagnostic APK with
`bash tests/guest/build-android.sh`. Build its supporting fixtures with
`bash tests/guest/build-frida-fixtures.sh`.

```sh
python3 tests/guest/qualify_frida.py --instance 0 --package io.github.kernelsuemulator.probe --cycles 100
python3 tests/guest/qualify_frida_helpers.py --instance 0
```

The current owned diagnostic APK includes a JNI probe and a continuously rendering `GLSurfaceView`, so it exercises EGL and Java frame/lifecycle hooks. Unity uses its own native renderer; Archero qualification observes EGL plus actual Activity lifecycle callbacks instead of assuming every frame invokes Choreographer.

```sh
python3 tests/guest/qualify_frida_cli.py --instance 0 --package "$RE_TARGET_APP" --seconds 20 --filesystem
python3 tests/guest/qualify_frida_lifecycle.py --instance 0 --package "$RE_TARGET_APP" --cycles 30
python3 tests/guest/qualify_frida_extra.py --instance 0 --package "$RE_TARGET_APP" --case native_child_gating
```

Run the device suites sequentially because they share the foreground application.
The harnesses write their reports and captures to ignored `out/audit/`.
Restart the selected application after tracing to release temporary Java classes
and deoptimization state.

## Current API notes

`BinaryMetadata.from_file()` reads a Frida binary's version and architectures without
executing it. The API exposes `gadget_path` for supported injection sessions, but that direct non-rooted-attach route was not exercised here. The separately qualified owned-APK `frida-apk`/wrap.sh route is not evidence for every direct Gadget injection mode.
Use module-instance symbol lookups and `--pause` when a spawned process should stay
suspended. The REPL and tracer load their bundled Java bridge automatically.

## Companion commands and target selection

Use the explicit current ADB device ID; MuMu can change its port at cold boot. These commands were exercised on owned diagnostics or the authorized lab game; replace placeholders with your intended target.

```sh
frida-dexdump -D "$RE_ANDROID_SERIAL" -N "$RE_TARGET_APP" -o dumps/dex
objection -S "$RE_ANDROID_SERIAL" -n "$RE_TARGET_APP" run 'android hooking list activities'
frida-il2cpp-bridge -D "$RE_ANDROID_SERIAL" -N "$RE_TARGET_APP" dump --out-dir dumps/il2cpp
```

DEXDump was validated by parsing its output with the Android SDK's `dexdump` and finding the owned app's expected classes. IL2CPP CLI dumps and `findManaged`, `describeManagedType`, and `traceManaged` were exercised against initialized Archero Unity 2022.3.62f2. `traceManaged` defaults to Unity's main thread; select a real attached IL2CPP thread explicitly when tracing another thread. A call made only on the agent thread is not evidence that a main-thread tracer failed.

`frida-pm` manages JavaScript/NPM packages; it is not an Android APK installer. `r2frida-compile` uses `-h` for help. `frida-join` needs the constructor-order correction above with tools 14.13.2. The kit's old `anti-anti-frida.py` asset is not a qualified macOS maintenance command: it uses incompatible `sed -i` assumptions and ambiguous file-offset/address patching. Do not reapply it to the already prepared kit. The secondary `frida-il2cpp` checkout is a Windows/GameAssembly.dll reference and is not the maintained Android bridge workflow.

The command-by-command matrix covers CLI attach/spawn, native/Java tracing, instruction tracing, file operations, watch/reload, portal join, discovery, injection, APK wrapping, DEXDump, IL2CPP, objection, r2frida, QBDI and the related Medusa/RMS launchers. It explicitly records unexecuted combinations; passing the five basic suites does not establish every companion feature.

## Security state during instrumentation

Frida server patches the live SELinux policy to support instrumentation. The current core preserves Android's real netlink-route restriction across policy export/reload; this fixes the initial audit's GETLINK regression. Server startup still adds instrumentation allow rules, so unchanged enforcement and seccomp do not imply unchanged confinement. Stopping the server does not remove those rules. A full MuMu stop/start restores the configured startup policy. Do not use `setenforce 0` as a compatibility fix.

The final Gadget-only policy check retained its configured NeoZygisk/Vector startup policy hash and ordinary-app GETLINK denial. This includes the optional framework rules and is not a claim of identity with the base-only policy. The independently qualified Gadget route uses that configured baseline. After a server session, restore the startup policy with a full stop/start, then reconnect to the new ADB port:

```sh
python3 ksu.py stop --instance INDEX
python3 ksu.py start --instance INDEX
python3 ksu.py verify-hardening --instance INDEX
```

### Medusa and RMS repairs

Medusa's maintained source now prioritizes an existing Frida device ID over interpreting MuMu's IP:port-shaped ADB ID as a server endpoint. `patches/medusa-mumu-device-selection.patch` records the change. Its Python environment was upgraded with its existing modified files compared and preserved, plus the current Java/itrace/file-watch/join corrections.

RMS 1.5.25 now uses Frida Node 17.32.3 and a compiled agent with the same qualified Java bridge. Its prior `DeviceManager.getDevice` call was invalid, and delayed Java initialization/RPC results broke early-spawn inspection. The maintained repair is reproducible after installing the matching Node dependency:

```sh
RE_RMS_DIR="$(npm root -g)/rms-runtime-mobile-security"
python3 scripts/prepare-rms-mumu.py "$RE_RMS_DIR"
```

Run the actual frontend workflows in isolated mutable copies, using the maintained source and interpreter, with the owned probe installed and matching server already running:

```sh
python3 tests/guest/qualify_frida_frontends.py --instance INDEX \
  --medusa-directory "$HOME/Tools/RE/android/medusa" \
  --medusa-python "$HOME/Tools/RE/android/medusa/.venv/bin/python" \
  --rms-directory "$RE_RMS_DIR"
```

This covers Medusa's owned noninteractive recipe and RMS attach/spawn, class/method inspection, Java/native hooks, object messages and background/resume in both Shell modes. It does not claim every Medusa module, RMS custom script, iOS workflow or browser interaction has been tested. Existing Medusa scratchpad/untracked work and RMS's two configuration files/44 custom scripts were preserved.

## Fork and tracing regression checks

Use the current ARM64 kit checksums, not the `17.32.3` version string alone. Older builds with that same version lack the local fixes. `compat/build-android.sh arm64` rebuilds server, inject and Gadget together and updates the Zygisk ZIP and checksums. For a fresh `b8e55b3` tool-source checkout, use the two runtime patches and builder-integration patch described in [patches](../patches/README.md).

The controlled child workflow starts an owned Java worker, completes its preparation RPC, enables gating, and triggers the worker externally. Parent Java RPC waits until the child has completed. The parent Java agent remains loaded. The alternative `native_child_gating` case unloads Java preparation before the fork and instruments the child with native RPC. Deliberate Java RPC/fork overlap is a separate stress case. The final PID-aware Java destructor correction passed both controlled and overlapping QJS/V8 cases; older V8 failures remain historical. The guard calls libc getpid because Process.id is cached. Inherited raw-fork children must exec before using Java. Keep ZygiskFrida's child gating disabled unless needed and separately qualified.

`qualify_frida_stalker.py` and `qualify_frida_fork.py` record both runtime/setting combinations. Concurrent lab runs should pass `--output DIRECTORY` to the CLI suite and `--output FILE` to the extra suite. Fork cases choose unique paths automatically, so generated handlers and reports cannot overlap.

RMS class enumeration also requires completion callbacks in both Android enumeration functions. `prepare-rms-mumu.py` recognizes the earlier reviewed repair and applies the guarded incremental correction before recompiling with the current Java bridge. Existing configuration and custom scripts are preserved.
