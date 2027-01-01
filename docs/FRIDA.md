# Frida on MuMu

This guide covers ARM64 Android 12 on MuMu Pro 1.9.2, with SELinux enforcing and Shell SU ADB Only enabled or disabled. Use an isolated lab for qualification. [Supported workflows and artifact hashes](FRIDA-PRODUCTION-2027-01-01.md).

Use undetected-frida **17.32.3** for the client, server, Gadget and inject binaries,
with **frida-tools 14.13.2**. The primary Python and isolated IL2CPP CLI environment
use the same versions and host compatibility repairs. The local inventory is
`~/Documents/temp/RE_TOOLS_INVENTORY.md`.

## Device setup and Gadget

Set `RE_ANDROID_SERIAL` from `adb devices -l` and `RE_TARGET_APP` to the Android
package identifier. Connect TCP devices with `adb connect "$RE_ANDROID_SERIAL"`.
MuMu's ADB port can change after restart. Set
`RE_FRIDA_SCRIPTS="$HOME/Documents/KernelSU-Emulator/scripts"` for the examples below.

The server path is `/data/local/tmp/uf-server`. Its file survives a normal emulator restart; its process stops. Reconnect to the current ADB port and start it again.
To deploy or replace it from the matching ARM64 kit:

    adb devices -l
    adb -s "$RE_ANDROID_SERIAL" push "$HOME/Documents/temp/undetected-frida-17.32.3/undetected-frida-server-17.32.3-android-arm64" /data/local/tmp/uf-server.new
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'pkill -TERM -x uf-server || true; for delay in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do pidof uf-server >/dev/null || exit 0; sleep 1; done; echo Server-shutdown-timed-out >&2; exit 1'" &&
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'chmod 755 /data/local/tmp/uf-server.new && mv /data/local/tmp/uf-server.new /data/local/tmp/uf-server'" &&
    adb -s "$RE_ANDROID_SERIAL" shell "su -c '/data/local/tmp/uf-server -D </dev/null >/dev/null 2>&1'"
    adb -s "$RE_ANDROID_SERIAL" shell "su -c 'ps -A -o USER,PID,NAME,ARGS | grep [u]f-server'"

Run the server as root through the quoted `su -c` commands. For startup diagnostics, run it without `-D` or output redirection. This MuMu profile supports ARM64 device binaries.

Build ARM64 runtimes from `~/Tools/RE/zygisk/undetected-frida-17.32.3`:

```sh
"$HOME/Tools/RE/zygisk/undetected-frida-17.32.3/compat/build-android.sh" arm64
```

The build includes the loader, Stalker syscall-restart and fork session-ownership fixes. Use the [patch instructions](../patches/README.md) when preparing a fresh source checkout.

### Zygisk Gadget fallback

When replacing installed Gadget binaries directly, restore root ownership and
`u:object_r:system_file:s0` on `libgadget.so` and `libgadget32.so` after the move;
ADB-pushed files otherwise keep `shell_data_file` and SELinux rejects executable
mapping in an app. Keep mode 0644 and SELinux enforcing.

Use the matching kit ZIP, `undetected-frida-zygisk-17.32.3-v1.9.0.zip`, when server
injection fails. KernelSU installation: `adb -s "$RE_ANDROID_SERIAL" shell "su -c '/data/adb/ksud module install /data/local/tmp/uf-zygisk.zip'"` after pushing that ZIP to `/data/local/tmp/uf-zygisk.zip`; reboot once after installation.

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

Use the NeoZygisk Frida compatibility loader with SELinux enforcing and AVC spoofing Off.

| Component | Required value |
| --- | --- |
| MuMu loader | `v2.4 (301-cc0bbba-frida-compat-pr182)` |
| `lib64/libzygisk.so` SHA-256 | `675083ef67fab4ccf023f2ccba1603c2d1452e08f2c7e9aa83812afe71829551` |
| Build toolchain | Android NDK `30.0.16248370`, CMake and Ninja |
| Development branch | [Jordan231111/NeoZygisk — frida-compat](https://github.com/Jordan231111/NeoZygisk/tree/frida-compat) |
| MuMu compatibility patch | [neozygisk-frida-compat.patch](../patches/neozygisk-frida-compat.patch) |

The compatibility patch preserves unrelated mutable mappings, executable-page permissions and reused source mappings. Apply it to its specified source base. Qualify rebuilt loaders with the cleanup regression and the Gadget suite before deployment.

## Reproducible corrections

Use these source branches with the compatibility patches and repair scripts in this repository:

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

For the existing IL2CPP CLI environment, set `RE_FRIDA_PYTHON` to `~/Tools/RE/venvs/frida-il2cpp-bridge-0.14.0/bin/python` instead. The Medusa environment uses Frida 17.32.3/tools 14.13.2; its Python is `~/Tools/RE/android/medusa/.venv/bin/python`. DEXDump has a separate launcher/environment and imports the qualified primary tools. Verify each selected interpreter; a PATH version check does not qualify all environments.
The repair scripts check the tools version and qualified original
source before editing. They preserve the other installed compatibility changes.
These repair host tools; installing KernelSU alone does not apply them.

The Java bridge uses the API-32 ARM64 Instrumentation offset `0x150`, holds ART's mutator lock during deoptimization and method-hook teardown, and guards inherited raw-fork destructors using libc getpid. Its SHA-256 is:

`7050f05ab4f1c52573673727e62f2cbc7e0fd8e5def52fcd18fd90bbd18a8f2f`.

Hot Java tracing uses `scripts/frida-android-init.js` before installing hooks.
Deoptimization prevents optimized callers from retaining stale hook paths after
unload. It affects only the instrumented process, and a process restart clears
that state. Native trace hooks call the original implementation. The lifecycle test repeatedly unloads Choreographer frame hooks while its selected
application continues rendering.

The macOS file monitor checks explicitly watched files every 0.5 seconds with one shared worker. It supports trace-handler reload and compiler watch.

The ARM64 instruction tracer uses `dmb ish` with a compiler memory clobber. `compat/fix-frida-tools.py` applies this correction.

r2frida 6.2.6 uses the Frida 17.32.3 macOS ARM64 devkit.
`patches/r2frida-6.2.6-info.patch` keeps the module-base and JNI-environment flags
separate.
To reproduce in `~/.local/share/radare2/r2pm/git/r2frida`, apply the patch, run
`make config.h`, `make -j4`, and `make user-install`. No new checkout is needed.

## Runtime requirements

- Use a terminal or PTY for interactive, asynchronous CLI tracing.
- Use `frida-trace` for native and Java function calls. `frida-strace` requires runtime BTF and BPF facilities that this 4.19 profile does not provide.
- `frida-discover` supports the native fixture and Java renderer with the Stalker syscall-restart correction. Handle `EINTR` from nonrestartable waits such as epoll.
- Ordinary app spawn/resume uses `-f`. Enable child gating only when needed and test the target's fork and lifecycle behavior.
- Select an application thread for `frida-itrace`. A GumJS event-loop thread is
  unsuitable as the instruction-trace target.
- An IL2CPP target must finish Unity initialization before metadata operations.

## Testing the installation

Select a disposable lab and replace `INDEX` below with its instance index. Build and install the repository's diagnostic APK with
`bash tests/guest/build-android.sh`. Build its supporting fixtures with
`bash tests/guest/build-frida-fixtures.sh`.

```sh
python3 tests/guest/qualify_frida.py --instance INDEX --package io.github.kernelsuemulator.probe --cycles 100
python3 tests/guest/qualify_frida_helpers.py --instance INDEX
```

The current owned diagnostic APK includes a JNI probe and a continuously rendering `GLSurfaceView`, so it exercises EGL and Java frame/lifecycle hooks. Unity uses its own native renderer; Archero qualification observes EGL plus actual Activity lifecycle callbacks instead of assuming every frame invokes Choreographer.

```sh
python3 tests/guest/qualify_frida_cli.py --instance INDEX --package "$RE_TARGET_APP" --seconds 20 --filesystem
python3 tests/guest/qualify_frida_lifecycle.py --instance INDEX --package "$RE_TARGET_APP" --cycles 30
python3 tests/guest/qualify_frida_extra.py --instance INDEX --package "$RE_TARGET_APP" --case native_child_gating
```

Run the device suites sequentially because they share the foreground application.
The harnesses write their reports and captures to ignored `out/audit/`.
Restart the selected application after tracing to release temporary Java classes
and deoptimization state.

## Current API notes

`BinaryMetadata.from_file()` reads a Frida binary's version and architectures without executing it. Direct Android attachment through `gadget_path` requires a debuggable app and a matching ARM64 Gadget. APK wrapping and Zygisk injection are separate deployment routes.

Use module-instance symbol lookups and `--pause` to keep a spawned process suspended. The REPL and tracer load their bundled Java bridge automatically.

## Companion commands and target selection

Use the explicit current ADB device ID; MuMu can change its port at cold boot. Replace the package and output placeholders with your intended target.

```sh
frida-dexdump -D "$RE_ANDROID_SERIAL" -N "$RE_TARGET_APP" -o dumps/dex
objection -S "$RE_ANDROID_SERIAL" -n "$RE_TARGET_APP" run 'android hooking list activities'
frida-il2cpp-bridge -D "$RE_ANDROID_SERIAL" -N "$RE_TARGET_APP" dump --out-dir dumps/il2cpp
```

Validate DEXDump output with the Android SDK's `dexdump` and check for expected classes. Run IL2CPP dumps and `findManaged`, `describeManagedType`, and `traceManaged` after Unity initializes. `traceManaged` uses Unity's main thread by default; select an attached IL2CPP thread explicitly when another thread is required.

`frida-pm` manages JavaScript/NPM packages. Use `r2frida-compile -h` for compiler help. Apply the `frida-join` repair for tools 14.13.2.

Use the maintained `frida-il2cpp-bridge` for Android. The separate `frida-il2cpp` checkout targets Windows `GameAssembly.dll`. The kit's `anti-anti-frida.py` is unsupported on macOS; use the maintained build and repair scripts above.

The [workflow matrix](FRIDA-PRODUCTION-2027-01-01.md) gives the supported commands, target requirements and limitations.

## Security state during instrumentation

Frida server adds instrumentation permissions to the live SELinux policy. The KernelSU core preserves Android's netlink-route restriction through policy export/reload. SELinux and app seccomp remain enforced.

Stopping the server leaves its instrumentation rules loaded. A full MuMu stop/start restores the configured startup policy. Gadget uses the policy supplied by the selected NeoZygisk/Vector configuration. Keep SELinux enforcing and reconnect to the current ADB port after restarting:

```sh
python3 ksu.py stop --instance INDEX
python3 ksu.py start --instance INDEX
python3 ksu.py verify-hardening --instance INDEX
```

### Medusa and RMS

Medusa selects MuMu by its explicit ADB device ID. Its environment is `~/Tools/RE/android/medusa/.venv/bin/python`, with Frida 17.32.3 and tools 14.13.2.

RMS 1.5.25 uses Frida Node 17.32.3 and the same Java bridge. Its preparation script configures device selection, Java startup, RPC completion, class enumeration and custom-script globals. Run it with the qualified Python environment:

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

The suite covers Medusa recipes and RMS attach/spawn, class/method inspection, Java/native hooks, object messages and background/resume in both Shell modes. It uses isolated configuration and script directories. Additional modules, scripts and iOS workflows require their own qualification.

## Fork and tracing regression checks

Use the ARM64 kit's `SHA256SUMS` to identify the runtime binaries. `compat/build-android.sh arm64` builds server, inject and Gadget together and updates the Zygisk ZIP. Fresh source checkouts need the runtime patches and builder integration listed in [patches](../patches/README.md).

The controlled fork case prepares an owned Java worker and triggers it after its preparation RPC completes. `--overlap-fork-rpc` also exercises RPC activity during the fork. `native_child_gating` unloads Java preparation before the fork and inspects the child through native RPC. Raw-fork children must exec before using Java; keep ZygiskFrida child gating disabled unless the target requires it.

`qualify_frida_stalker.py` and `qualify_frida_fork.py` cover QJS/V8 and both Shell settings. Use `--output DIRECTORY` for the CLI suite and `--output FILE` for the extra suite when running separate labs. Fork cases use unique output paths automatically.
