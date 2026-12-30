# Frida on MuMu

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
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'pkill -x uf-server || true'"
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'chmod 755 /data/local/tmp/uf-server.new && mv /data/local/tmp/uf-server.new /data/local/tmp/uf-server'"
    adb -s "$RE_ANDROID_SERIAL" shell "su -c '/data/local/tmp/uf-server -D </dev/null >/dev/null 2>&1'"
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'ps -A -o USER,PID,NAME,ARGS | grep [u]f-server'"

Run the server as root through the quoted `su -c` commands; remove `-D` and the
output redirection when diagnosing startup errors. The ARM64 server includes
matching 32-bit support. Use the ARM server on a 32-bit device and select
inject/Gadget libraries for the target process ABI.

The device source is
`~/Tools/RE/zygisk/undetected-frida-17.32.3`, with its ELF/library-discovery
compatibility changes. Rebuild using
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
For a 32-bit target on a 64-bit device, use `libgadget32.so` and
`libgadget32.config.so`. `on_load: wait` blocks startup.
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

The loader source is
`~/Tools/RE/zygisk/NeoZygisk-frida-compat-pr182-2.4-298`. Instance 0 uses upstream
`cc0bbba` plus the mutable-map correction and
[PR #182](https://github.com/JingMatrix/NeoZygisk/pull/182)'s executable-page
correction, version `v2.4 (301-cc0bbba-frida-compat-pr182)`.
`patches/neozygisk-frida-compat.patch` contains both corrections relative to that
upstream commit. Preserve both when rebuilding: they address different mapping
permissions. The tested configuration keeps SELinux enforcing and AVC spoofing Off.

## Reproducible corrections

The maintained sources are pushed to these branches:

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
```

For the existing IL2CPP CLI environment, set `RE_FRIDA_PYTHON` to
`~/Tools/RE/venvs/frida-il2cpp-bridge-0.14.0/bin/python` instead.
The repair scripts check the tools version and qualified original
source before editing. They preserve the other installed compatibility changes.
These repair host tools; installing KernelSU alone does not apply them.

The Java correction supplies the missing API-32 ARM64 Instrumentation offset
`0x150`, measured from MuMu's actual `EnableDeoptimization` instructions and
cross-checked against Android 12/12L source. It holds ART's mutator lock through
the bridge's existing suspend/resume helper during deoptimization and method
patch teardown. `Java.deoptimizeEverything()` now passes in the diagnostic APK
and Epic Conquest 2. The qualified bundled bridge SHA-256 is
`0d63427b4281cacbf14b79824038bf150dc93478042c05f8f7637c073c60a127`.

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
  `frida-strace` needs kernel facilities that this kernel does not expose.
- Leave child gating disabled while a Java bridge is loaded. Native-only child
  gating is a separate supported sequence. Ordinary app spawn/resume uses `-f`.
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

For frame-based tracing, select a test application that continuously renders through
EGL or Vulkan. The plain diagnostic Activity does not exercise that renderer path.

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
executing it. Sessions that use Gadget injection accept `gadget_path` on attach.
On non-rooted Android, attach to an already running debuggable app is supported.
Use module-instance symbol lookups and `--pause` when a spawned process should stay
suspended. The REPL and tracer load their bundled Java bridge automatically.
