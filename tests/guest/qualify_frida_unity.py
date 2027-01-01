#!/usr/bin/env python3
"""Read-only initialized Unity/IL2CPP checks in the explicitly authorized lab app.

The optional diagnostic agent must be reviewed by the caller. This does not
exercise purchases, accounts, rewards, or game feature modifications.
"""
import argparse
import json
import re
import sys
import time
import uuid
from pathlib import Path

import frida
import frida_tools

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from ksu_emulator.common import ROOT, save_json, sha256
from ksu_emulator.mumu import MuMu
from frida_context import context
from qualify_frida import bounded


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--instance', type=int, required=True)
    p.add_argument('--package', required=True)
    p.add_argument('--bridge', type=Path, required=True)
    p.add_argument('--assembly', default='Assembly-CSharp')
    p.add_argument('--class-name', required=True)
    p.add_argument('--diagnostic-agent', type=Path)
    p.add_argument('--remote', help='Explicit Gadget/server host:port')
    args = p.parse_args()
    assert re.fullmatch(r'[A-Za-z][A-Za-z0-9_.]+', args.package)
    m = MuMu(); a = m.connect(args.instance)
    pid = int(a.shell('pidof ' + args.package))
    original = re.search(r'^Value: ([01])$', a.su('/data/adb/ksud feature get 6'), re.M).group(1)
    out = ROOT / 'out/audit' / ('frida-unity-' + uuid.uuid4().hex[:12] + '.json')
    report = {'package': args.package, 'bridge_sha256': sha256(args.bridge), 'cases': {}, 'passed': False,
              'remote': args.remote, 'server_running': bool(a.su('pidof uf-server', check=False))}
    if args.remote:
        report['gadget_sha256'] = a.su('sha256sum /data/local/tmp/re.zyg.fri/libgadget.so').split()[0]
    bridge = args.bridge.read_text()
    java = (Path(frida_tools.__file__).parent / 'bridges/java.js').read_text()
    helper = (ROOT / 'scripts/frida-il2cpp-inspect.js').read_text()
    init = (ROOT / 'scripts/frida-android-init.js').read_text()
    agent = java + '\nglobalThis.Java = bridge;\n' + bridge + '\n' + helper + '\n' + init + '''
let frames = 0, javaLifecycle = 0;
const egl = Process.getModuleByName('libEGL.so').getExportByName('eglSwapBuffers');
Interceptor.attach(egl, { onEnter() { frames++; } });
Java.perform(() => {
 const activity = Java.use('android.app.Activity');
 for (const name of ['onPause', 'onResume']) {
   const method = activity[name].overload();
   method.implementation = function() { javaLifecycle++; return method.call(this); };
 }
});
rpc.exports = {
 inspect(assembly, type) {
   return Il2Cpp.perform(() => ({ unity: Il2Cpp.unityVersion,
     assemblies: Il2Cpp.domain.assemblies.map(a => a.name),
     classCount: Il2Cpp.domain.assembly(assembly).image.classes.length,
     native: Process.arch, module: Il2Cpp.module.name,
     selected: Il2Cpp.domain.assembly(assembly).image.class(type).name }));
 },
 describe(assembly, type) { return describeManagedType(assembly, type); },
 find(assembly, type, method) { return findManaged(assembly, type, method); },
 frames() { return { native: frames, javaLifecycle }; }
};
'''
    try:
        for mode in (1, 0):
            a.su(f'/data/adb/ksud feature set 6 {mode}; /data/adb/ksud feature save')
            row = {'context': context(a), 'pid': pid, 'messages': []}
            report['cases'][str(mode)] = row
            device = (frida.get_device_manager().add_remote_device(args.remote) if args.remote
                      else frida.get_device(a.serial, timeout=5))
            session = bounded(device.attach, pid)
            script = bounded(session.create_script, agent)
            script.on('message', lambda msg, data: row['messages'].append(msg))
            extra = None
            try:
                bounded(script.load)
                row['metadata'] = bounded(script.exports_sync.inspect, args.assembly, args.class_name)
                assert row['metadata']['native'] == 'arm64' and row['metadata']['classCount'] > 0
                row['type'] = bounded(script.exports_sync.describe, args.assembly, args.class_name)
                assert row['type']['methods'] and row['type']['fields']
                method = row['type']['methods'][0]['name']
                row['find_results'] = bounded(script.exports_sync.find, args.assembly, args.class_name, method)
                assert row['find_results']
                if args.diagnostic_agent:
                    row['diagnostic_agent_sha256'] = sha256(args.diagnostic_agent)
                    extra = bounded(session.create_script, bridge + '\n' + args.diagnostic_agent.read_text())
                    extra.on('message', lambda msg, data: row['messages'].append(msg))
                    bounded(extra.load)
                time.sleep(8)
                row['frames'] = bounded(script.exports_sync.frames)
                assert row['frames']['native'] > 10, row['frames']
                # Lifecycle control, not evidence of the native Mac Home control.
                a.shell('am start -W -a android.intent.action.MAIN -c android.intent.category.HOME')
                time.sleep(2)
                row['background_metadata'] = bounded(script.exports_sync.inspect, args.assembly, args.class_name)
                row['native_resume'] = m.open_app(args.instance, args.package)
                time.sleep(3)
                row['resumed_frames'] = bounded(script.exports_sync.frames)
                assert row['resumed_frames']['native'] > row['frames']['native']
                assert row['resumed_frames']['javaLifecycle'] >= 2, row['resumed_frames']
                assert not [msg for msg in row['messages'] if msg.get('type') == 'error']
                row['passed'] = True
            finally:
                if extra is not None: bounded(extra.unload)
                bounded(script.unload)
                bounded(session.detach)
                save_json(out, report)
            assert a.shell('pidof ' + args.package) == str(pid)
        report['passed'] = all(r.get('passed') for r in report['cases'].values())
    except Exception as e:
        report['error'] = str(e)
        raise
    finally:
        a.su(f'/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save')
        save_json(out, report)
        print(out)


if __name__ == '__main__':
    main()
