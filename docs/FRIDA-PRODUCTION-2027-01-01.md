# Frida production qualification — January 1, 2027

This report covers the **Frida-related** content throughout `RE_TOOLS_INVENTORY.md`, this repository's [Frida guide](FRIDA.md), actual installed launchers/environments, the five original suites and additional companion/workload checks. Unrelated inventory entries were not audited or changed. Tests ran in isolated ARM64 MuMu labs with real SELinux enforcement and Shell SU ADB Only both On and Off unless a row says otherwise. Original instances 0/1 and their app preferences/saves remained untouched.

This supersedes the [earlier January 1 snapshot](FRIDA-QUALIFICATION-2027-01-01.md). Current core is `2dc30c78f53c92f98f5202ad8ed9f4429cf6dada1ab24ee2621c8c8e742444a5`, SUSFS is `8206d93b58e9952dce81510fa2876d298e2dde831b60146633579bf4a53431e8`, and ksud is `6d2c496bb44e5b2f871b7513e940ac6d209002c898a8155b6b3cec9b937ad3a1`. The [production evidence index](audit-2027-01-01/production/evidence.json) binds each result to its exact tested inputs. Historical reports keep their original hashes; scratch files and captures are removed after evidence export.

The final bridge fixes inherited raw-fork cleanup using libc `getpid`; GumJS caches `Process.id`, so the initial PID guard was rejected. Parent mutator-lock, API-32 layout and deoptimization corrections remain. Twenty V8 repetitions, forty controlled QJS/V8 cases, twenty intentional RPC/fork-overlap cases and six active-session server restart/reconnections passed. Fork children must exec before using Java; these results do not make an inherited ART runtime safe for arbitrary child Java work.

## Environments and inputs

| Item | Verified selection / identity |
| --- | --- |
| Primary Python / CLI | `/opt/homebrew/opt/python@3.11/bin/python3.11`, Python 3.11.16; Frida 17.32.3/tools 14.13.2. Actual CLI shebangs were checked. |
| DEXDump | `~/Tools/RE/venvs/frida-dexdump/bin/python`, Python 3.11; maintained 2.0.1 source `a05c3c82d01a11b13646361aaf737c2388c256bd`; uses the qualified primary tools. |
| IL2CPP CLI | `~/Tools/RE/venvs/frida-il2cpp-bridge-0.14.0/bin/python`, Python 3.14.8; matching Frida/tools; bridge source `af361f544de8c0016d7cc24be7a87e83b3c4029d`. |
| Medusa | Actual launcher selects `~/Tools/RE/android/medusa/.venv/bin/python`. Upgraded from Frida 17.26.3/tools 14.13.1 to matching 17.32.3/14.13.2. Source `0642cc6` plus recorded selector patch. Existing modified files were compared and retained; existing untracked user agent was not touched. |
| RMS | Installed Node 26.15.1 package `rms-runtime-mobile-security` 1.5.25; Node Frida upgraded from 17.17.0 to 17.32.3. Guarded source/agent repair is in `scripts/prepare-rms-mumu.py`. Two configuration files and 44 custom scripts were byte-for-byte preserved. |
| Server | SHA-256 `a34767f8c678e065a27069c32eb5c9baf6aa66145a684688a4f9f244ec52dfb4`, actual matching ARM64 kit. Normal cold boot stops its process while retaining its file. |
| Gadget | SHA-256 `6992833a9b30a6832146ac49e74b7e7229d7e28524f7bcc05df3d677274b0592`, actual installed ARM64 library. Server-free tests prove an independent route. |
| Java bridge | SHA-256 `7050f05ab4f1c52573673727e62f2cbc7e0fd8e5def52fcd18fd90bbd18a8f2f`; measured API-32 Instrumentation offset and mutator-lock corrections retained. Separately bundled npm bridges do not automatically inherit it. |
| NeoZygisk | Actual installed `lib64/libzygisk.so` SHA-256 `675083ef67fab4ccf023f2ccba1603c2d1452e08f2c7e9aa83812afe71829551`; version 301-cc0bbba compatibility payload. Maintained `447ef82` plus seven local edits builds in isolation but produces a different binary; it was not silently substituted. |
| Vector / ZygiskFrida | Vector 2.2/3120/API 102 and ZygiskFrida 1.9.0/code 12, copied read-only from the original installed payload into the lab. The upgraded ZygiskFrida ZIP contains the tested Gadget; the module upgrade preserved exact configuration bytes. Neo and Vector payload identities are separately retained in the evidence; they are not represented as unmodified upstream releases. |
| Owned diagnostic APK | SHA-256 `26950207930fde191ade022ac6a6c7978d42060ab11277f421d803fa2e6ddf0d`; JNI, Java and EGL renderer, sensor, silent-audio and control probes. Temporary wrapped APK was signed with the same owned lab key and the original APK restored. |

`BinaryMetadata.from_file()` confirms server/inject/Gadget version 17.32.3 and ARM64 architecture. It does not establish ARM32 execution. All original installed native APKs examined have an ARM64 variant; the guest rejects the ARM32 fixture. ARM variants in the kit remain unqualified and are outside the supported target.

## Tool and command coverage

`D` below means the explicitly selected current ADB device ID (`-D "$RE_ANDROID_SERIAL"`); `H` means an explicitly forwarded loopback Gadget endpoint (`-H host:port`). Commands were run sequentially per lab. “Pass” applies to the described operation and target, not every option offered by a tool.

| Tool / documented command or workflow | Environment, target and transport | Result and evidence / boundary |
| --- | --- | --- |
| ADB reconnect, wait for boot, matching server deployment/start | Native `adb`, selected lab; root via quoted `su -c`; exact server hash | Pass. Cold boots change ports; no fallback to another connected device. File survives boot, process does not. |
| `frida-ps -D D -a`, device/application enumeration | Primary CLI, owned probe / Archero, server | Pass; expected package/PID visible. [Companion report](audit-2027-01-01/production/frida-commands-shell1.json). |
| `frida-ls-devices` | Primary CLI, host enumeration | Pass as enumeration only; no claim that every listed device was qualified. |
| `frida -D D -N APP --runtime=qjs -l init.js -l agent.js` | Primary CLI, owned app; actual Unity separately | Pass, native and Java markers, original calls retained. Both Shell settings. |
| `frida -f APP`, pause/attach/resume | Primary API/CLI, owned app; Gadget identifier separately | Pass. Early native attachment, resume and app survival observed. RMS early Java spawn was separately repaired/tested. |
| Python `get_device`, attach/create/load/RPC/unload/detach | Primary and applicable isolated environments | Pass, 100-cycle suite and fresh-session reconnect. [Plain suite index](audit-2027-01-01/production/frida-plain.json). |
| `frida-trace` native `getaddrinfo` and Java Choreographer/Activity patterns | Primary CLI with PTY; D and H | Pass, actual calls and ongoing rendering. Live handler edits/reload passed. Unity uses EGL plus Activity lifecycle rather than assuming Choreographer supplies every frame. |
| `frida-itrace` on selected app thread | Primary CLI with PTY; D and H | Pass; recorded instruction trace. Agent/GumJS thread selection is not qualified. Existing CModule/compiler fixes retained. |
| `frida-ls`, `frida-push`, `frida-pull`, `frida-rm` | Primary CLI, owned app files over D | Pass, bytes checked and owned files removed. Not a claim of arbitrary filesystem access. |
| `frida-kill` and owned-target restart | Primary CLI, owned diagnostic PID | Pass; only owned process killed and relaunched. |
| `frida-compile`, compiler watch | Primary tools 14.13.2, owned source/agent, host + D | Pass, compiled marker and actual source-change reload. Both Shell settings for runtime cases. |
| `frida-create agent`, `frida-create cmodule` | Primary host CLI, new owned project directories | Pass as project generation; generated projects/commands are separate from guest runtime coverage. |
| `frida-pm` search/install | Primary host CLI, owned project and pinned JS types | Pass. This is the JavaScript/NPM package manager, not Android APK installation. |
| `frida-join` / authenticated portal join | Primary tools, controlled local portal and owned agent | Pass after constructor-order repair. No external portal or other user's target was used. |
| `frida-discover` on native-only fixture | Primary CLI, owned bounded ARM64 executable, D | Pass including clean exit in both Shell settings. [Restart/discovery report](audit-2027-01-01/production/frida-restart.json). |
| `frida-discover` on Java renderer | Same CLI/server, owned APK | **Pass:** actual function discovery and clean disposal in both settings after the ARM64 Stalker restart fix. Dedicated blocked pipe/futex/epoll and repeated all-thread tests verify departure behavior; Linux epoll EINTR remains a normal interruption case. |
| `frida-strace` | Primary CLI/server, owned target | **Unavailable:** ENOENT; required runtime BTF/CO-RE and newer BPF facilities are absent. This kernel does have BPF/syscall tracing support. Negative regression observation is not a successful trace. |
| `frida-inject -p PID -s agent.js -R qjs -e` | Matching ARM64 inject, owned app, root command route | Pass, at least 100 native calls plus Java result 37, app seccomp2, enforcement1; both settings. `-e` eternalizes the agent, so the owned target was stopped afterward. [Report](audit-2027-01-01/production/frida-inject.json). |
| `frida-apk`, alignment/signature verification, install/restart | Owned debuggable APK + matching Gadget, no server | Pass after repairing the stock-hash-checked logwrapper label. Remote CLI and Java/native results pass in both modes; original APK/hash and data restored. [Report](audit-2027-01-01/production/frida-apk.json). |
| ZygiskFrida configuration, Gadget `-H ... -n Gadget` | Actual Neo/ZygiskFrida/Gadget; owned app; no server | Pass: cold boots, 30 Java/native sessions per setting, background/resume, disconnect/reconnect, CLI trace/itrace/REPL, disable/restart with no endpoint, exact configuration restoration. [Report](audit-2027-01-01/production/frida-gadget.json). |
| Gadget `on_load:wait`, `spawn(['re.frida.Gadget'])`, resume | Same actual loader, owned app | Pass; attached while waiting, then resumed and new process observed. General application spawn via Gadget is not implied beyond this contract. |
| Server stop/restart/reconnect | Primary API, active owned app session | Pass: three graceful server restarts per Shell setting, new server PIDs and same live app PID; fresh Java/native session works. Wait for server exit before restarting. |
| Background operation / persistent session resume | Owned app and actual Unity; server and Gadget cases distinct | Pass for recorded background RPC/resume. Server persistent-session state survives the controlled transient transport loss; Gadget record proves fresh-session reconnect to the same PID, not every persistence mode. |
| Java/native child gating, workers and Java backtraces | Five-suite extra cases, owned bounded fixture | Pass on current artifacts in both settings, including the controlled Java child case. Earlier blanket unsupported wording is superseded for this fixture; arbitrary-app child gating remains unqualified. |
| `frida-dexdump -D D -N APP -o DIRECTORY` | DEXDump venv, owned APK | Pass end to end in both settings: output DEX parsed by Android SDK dexdump, expected ProbeActivity/RenderProbe material found. Framework dumps are counted separately. No usability claim solely from file creation. |
| `frida-il2cpp-bridge -D D -N APP dump --out-dir ...` | Python 3.14 CLI, initialized stock Archero 8.5.1 | Pass in both settings; complete metadata output and expected EntityHero/WeaponBase/GetBodyScale material checked. Private game dumps are not distributed. [Server report](audit-2027-01-01/production/archero-server.json). |
| `frida-il2cpp-bridge -H H -n Gadget dump ...` | Same CLI, actual Archero/Vector/module, no server | Pass independently in both settings, expected material checked and config restored. [Gadget report](audit-2027-01-01/production/archero-gadget.json). |
| `frida-find.js` helpers | Owned Java/native fixture, primary patched bridge | Pass for module/export/Java lookup. No inference that arbitrary obfuscated targets expose the same names. |
| `frida-il2cpp-inspect.js`: find/describe/traceManaged | Initialized Unity, server and applicable Gadget metadata cases | Find/describe pass; actual traceManaged call/return verified on Unity's main thread in both settings. The helper defaults to that thread; an agent-thread-only call is not a failed main-thread trace. |
| `frida-tls-capture.js` | Owned native/Conscrypt diagnostics | Pass for the recorded normal plaintext API observations. No claim of certificate/pinning bypass or arbitrary encrypted-protocol recovery. |
| `objection -S D -n APP run 'android hooking list activities'` | Primary Python 3.11, owned app | Pass in both settings; expected Activity returned. Other objection commands are not blanket-qualified. |
| `r2 -Q -c ':i' frida://0` / remote attach URI | Installed r2frida 6.2.6/ABI174, host/owned Android PID | Host check and real remote information query pass. JNI and module-base flags remain separate. `-Q` avoids the known ordinary-quit batch wait. |
| `r2frida-compile -S -o ... owned.js` | Actual installed compiler, host output then owned app RPC | Pass: compiled agent loads and returns ARM64/PID/value46. `-h` is the supported help spelling. [Report](audit-2027-01-01/production/frida-r2-compiler.json). |
| `qbdi-frida-template-AARCH64` + owned arithmetic trace | QBDI 0.12.1 host library and actual Android ARM64 archive | Pass separately on macOS and Android; result46 and traced instructions verified. Android fixture is a native root process, not arbitrary-app/game QBDI qualification. [Android report](audit-2027-01-01/production/frida-qbdi-android.json). |
| Medusa noninteractive recipe / `medusa` selected environment | Actual maintained interpreter/source, isolated mutable workspace, owned app D | Pass in both settings after device-ID repair/environment update. User scratchpad/untracked work retained. iOS and the other available modules were not exercised. |
| RMS launcher / HTTP frontend attach/spawn / custom agent | Actual repaired source/Node binding/compiled agent in isolated config; owned app D | Pass in both settings: classes/methods, Java/native hooks, object messages, background/resume. Test listener alone binds loopback; installed configuration/listener behavior is preserved. Not every browser interaction or custom script is qualified. [Frontend report](audit-2027-01-01/production/frida-frontends.json). |
| Four repair scripts: tools, Java bridge, file watch, join | Primary, IL2CPP and updated Medusa environments | Pass/idempotent, qualified versions and source hashes checked. Stronger prior compatibility files retained. |
| Neo cleanup regression / isolated source rebuild | Maintained source plus preserved local edits; actual guest cleanup fixture | Cleanup regression passes; isolated NDK30 build succeeds. Rebuilt artifact differs from installed loader and was not promoted as identical. |
| `compat/build-android.sh [arm|arm64]` | Maintained source recipe | **Pass for ARM64:** clean source rebuild of server, inject and Gadget, matching kit/checksum/ZIP update and actual module upgrade with saved configuration preserved. ARM execution remains outside scope. Source pins and patches are reproducible; randomized build substitutions are not a promise of identical future bytes. |
| r2frida `make config.h`, `make`, `make user-install` | Existing maintained dirty checkout | **Not rerun in place**; preserve unrelated changes and the qualified installed plugin. Runtime information/compile workflows were tested separately. |
| Direct non-root `session.attach(..., gadget_path=...)` | API exists | **Pass on the separately built debuggable owned APK**, server absent, both settings: Java result37, ARM64, ordinary app UID and seccomp2. The ordinary non-debuggable APK is correctly rejected. Original APK restored; this route does not attach to arbitrary non-debuggable stock apps. |
| Secondary `frida-il2cpp` checkout | `cb13db4`, Windows/GameAssembly.dll assumptions | **Inapplicable without adaptation** to this Android workflow. Use the actually qualified maintained bridge; no claim of Android support from source presence. |
| Kit `anti-anti-frida.py` | Old optional asset | **Declined/unqualified:** incompatible macOS sed assumptions and ambiguous file-offset/address patching. Not executed on already prepared runtimes. |

All five original suites remain reproducible in `tests/guest/qualify_frida*.py`; additional command, Gadget, Unity and frontend suites preserve explicit target selection. Curated reports are retained under `docs/audit-2027-01-01/production/`; raw captures, compiled probes and private game metadata dumps are removed during final cleanup.

## Actual Archero configurations

The project's README/bundle targets stock 8.5.0 (14887), while read-only inspection of the actual original installation found **stock 8.5.1 (14891)** and module **0.2.0 (2)**. The provided release APK was **0.2.1 (3)**; source HEAD `c7d0a5353a4103fd45f1415a4e1f2e02806fd16c` declares 0.2.3 (5) and was not modified or rebuilt. These identities are not interchangeable.

The supplied `archero-8.5.0-microg.apks` is a modified bundle, not the stock baseline. Its retained original APK members were recovered and independently signature-verified; the actual installed 8.5.1 complete four-split set was subsequently copied read-only and verified. Publisher certificate SHA-256 is `b0ede67e0d22398c72c420d5019c309e627c274b2ac22704c976da11303c6204`. No external game download was necessary, and no original app data/account/save was cloned.

| Configuration / check | Outcome |
| --- | --- |
| Publisher-signed stock 8.5.0; framework/module stages separately | Startup/rendering and initialized Unity/IL2CPP passed in earlier dated candidate reports. Not substituted for the newer actual version. |
| Actual stock 8.5.1, Archero module disabled | Startup/rendering and Java/native/IL2CPP checks passed; loader/framework presence is recorded rather than called a framework-free baseline. |
| Actual stock 8.5.1 + Vector/API102 + actual module0.2.0 | Menu opens/closes, module appears in Manager and runtime controls function. Game's KernelSU root profile remains denied. |
| Reversible visual check | Body size1 → 2, masterOff → 1, masterOn → 2, coldboot/restart → 2, Reset → 1. Measured Unity transform agrees; body radius remains approximately0.45. Both Shell settings passed on final artifacts. |
| Server instrumentation | Reviewed read-only diagnostic agent, Java Activity hooks, native EGL hooks, managed lookup/description/trace, complete IL2CPP CLI dumps and background/resume passed. |
| Gadget instrumentation, server absent | Actual Neo/ZygiskFrida/Gadget with Vector/module: Unity suite and complete IL2CPP dumps pass independently in both settings; exact config restored. |
| Deliberately unclaimed | Every advertised module hook/feature, source-only module0.2.3, modified microG/LSPatch account flow, purchases, competitive play, all lifecycle combinations in other apps. A “65 hooks installed” status is not behavior proof. |

Exact game/split/module/bridge/runtime hashes are recorded in [stock identities](audit-2027-01-01/archero-stock-identities.json), [server](audit-2027-01-01/production/archero-server.json), [Gadget](audit-2027-01-01/production/archero-gadget.json), and [visual results](audit-2027-01-01/production/archero-visual.json). Full task APK copies, library/DEX dumps, game metadata, lab signing keys and screenshots are deleted during final cleanup and excluded from the release ZIP. The user's original Archero project and supplied bundles remain untouched.

## Security and recovery boundary

Global SELinux enforcement=1 does not imply unchanged confinement. The final core fixes the measured netlink-route export/reload loss: GETLINK denial, real seccomp/SIGSYS and SELinux canary protection survive omitted-bit reloads and server startup. The optional server still adds instrumentation permissions; stopping it leaves those allow rules loaded. A full MuMu stop/start restores the configured startup policy. Do not use `setenforce 0` as a compatibility fix.

The server-free Gadget test retained its configured NeoZygisk/Vector startup policy hash and GETLINK denial. That optional-framework policy already includes Vector rules and is not claimed identical to the base-only installation. This route supports the tested workload without the server's policy round-trip.

Revocation prevents new privileged KernelSU requests; it cannot remove privileges from already-root processes, including an app that explicitly roots itself. Stop owned helpers or cold-boot, then restart the ordinary app. Existing configurations were restored after tests; no original-instance root grants or saves were changed.

## Additional final regressions

RMS's two Android class-enumeration functions omitted Frida's required `onComplete` callback. They could return partial class lists while logging agent errors. The full repair and guarded incremental update now add those callbacks; the frontend harness rejects agent errors, waits for hooks to arm and observes background/resume before requiring hook output. Source, compiled agent, Node binding and bridge hashes are recorded together.

Direct jailed `gadget_path` attachment, APK wrapping, server injection and Zygisk Gadget are four different routes. Each has separate evidence. The non-debuggable rejection is an expected negative case, not a failure of the successful debug-app route. Frida strace's kernel dependency remains unavailable and is explicitly excluded from passing command counts.

The native discovery, injection, QBDI and r2 compiler reports retain their actual target contexts. QBDI's arithmetic fixture is not an assertion of arbitrary game QBDI compatibility. No report claims every third-party plugin, custom script, iOS feature or published module hook works.
