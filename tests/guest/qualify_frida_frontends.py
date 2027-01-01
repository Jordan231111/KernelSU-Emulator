#!/usr/bin/env python3
"""Exercise maintained Medusa/RMS frontends in isolated mutable workspaces.

Requires the owned probe APK and a running matching Frida server. No installed
frontend configuration, scratchpad, custom script or database is modified.
"""
import argparse
import json
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu
from frida_context import context

PACKAGE = 'io.github.kernelsuemulator.probe'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instance', type=int, required=True)
    parser.add_argument('--rms-directory', type=Path)
    parser.add_argument('--medusa-directory', type=Path)
    parser.add_argument('--medusa-python', type=Path)
    args = parser.parse_args()
    if not (args.rms_directory or args.medusa_directory):
        parser.error('Select at least one frontend')
    if args.medusa_directory and not args.medusa_python:
        parser.error('--medusa-python selects the actual maintained environment')
    m = MuMu(); a = m.connect(args.instance)
    paths = a.shell('pm path ' + PACKAGE).splitlines()
    if len(paths) != 1 or a.su('sha256sum ' + shlex.quote(paths[0][8:])).split()[0] != sha256(ROOT / 'out/guest-tests/android/probe.apk'):
        raise Error('Install this checkout\'s owned diagnostic APK first')
    if a.su('cat /sys/fs/selinux/enforce') != '1' or not a.su('pidof uf-server', check=False):
        raise Error('Requires real SELinux enforcement and the selected lab server')
    original = re.search(r'^Value: ([01])$', a.su('/data/adb/ksud feature get 6'), re.M).group(1)
    out = ROOT / 'out/audit' / ('frida-frontends-' + uuid.uuid4().hex[:12]); out.mkdir(parents=True)
    report = {'context': context(a), 'cases': {}, 'sources': {}, 'passed': False}

    def case(name, action):
        print('START', name, flush=True)
        try:
            report['cases'][name] = {'passed': True, 'observed': action()}
        except Exception as error:
            report['cases'][name] = {'passed': False, 'error': str(error), 'exception': type(error).__name__}
        save_json(out / 'results.json', report)
        print('PASS' if report['cases'][name]['passed'] else 'FAIL', name, flush=True)
        a.shell('am force-stop ' + PACKAGE)

    with tempfile.TemporaryDirectory(prefix='ksu-frida-frontends-') as temporary:
        work = Path(temporary)
        medusa = rms = None
        if args.medusa_directory:
            source = args.medusa_directory.expanduser().resolve(); medusa = work / 'medusa'; medusa.mkdir()
            names = subprocess.check_output(['git', '-C', str(source), 'ls-files', '-z']).decode().split('\0')
            for name in filter(None, names):
                src = source / name
                if src.is_file() and not src.is_symlink():
                    dst = medusa / name; dst.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(src, dst)
            report['sources']['medusa'] = {'path': str(source), 'source_sha256': sha256(source / 'medusa.py'),
                'python': str(args.medusa_python), 'environment': subprocess.check_output(
                    [str(args.medusa_python.expanduser()), '-c', 'import sys,frida,importlib.metadata as m;print(sys.executable);print(frida.__version__);print(m.version("frida-tools"))'], text=True)}
            (medusa / 'owned.recipe').write_text("console.log('MEDUSA_OWNED:'+Java.use('android.os.Process').myUid()+':'+Process.arch);\n")
        if args.rms_directory:
            source = args.rms_directory.expanduser().resolve(); rms = work / 'rms'
            shutil.copytree(source, rms, ignore=shutil.ignore_patterns('node_modules', '.git', 'console_logs'))
            (rms / 'node_modules').symlink_to(source / 'node_modules', target_is_directory=True)
            script = rms / 'rms.js'; text = script.read_text()
            original_bind = 'server.listen(PORT_INTERFACE, () => {'
            if text.count(original_bind) != 1:
                raise Error('Review the selected RMS listener before running an isolated copy')
            script.write_text(text.replace(original_bind, "server.listen(PORT_INTERFACE, '127.0.0.1', () => {"))
            (rms / 'config/config.json').write_text(json.dumps({'device_type': 'ID',
                'system_package_Android': 'io.github.kernelsuemulator.absent', 'system_package_iOS': 'owned-unavailable',
                'device_args': {'host': '', 'id': a.serial}}))
            report['sources']['rms'] = {'path': str(source), 'hashes': {name: sha256(source / name) for name in
                ['rms.js', 'agent/RMS_core.js', 'agent/compiled_RMS_core.js', 'node_modules/frida/build/frida_binding.node']},
                'lab_adapter': 'Loopback listener only; owned absent baseline package avoids attaching system apps'}

        def medusa_run(mode):
            a.shell('am force-stop ' + PACKAGE)
            output = out / f'medusa-{mode}-app.log'
            command = [str(args.medusa_python.expanduser()), str(medusa / 'medusa.py'), '--not-interactive',
                '-r', str(medusa / 'owned.recipe'), '-t', '3', '-p', PACKAGE, '-d', a.serial, '-s', str(output)]
            with (out / f'medusa-{mode}.log').open('w') as log:
                result = subprocess.run(command, cwd=medusa, stdout=log, stderr=subprocess.STDOUT, timeout=60)
            text = output.read_text() if output.exists() else ''
            if result.returncode or 'MEDUSA_OWNED:' not in text or ':arm64' not in text:
                raise Error('Medusa did not complete the owned Java/native recipe')
            return {'command': command, 'exit': result.returncode, 'owned_marker': True}

        def rms_run(mode, launch):
            a.shell('am force-stop ' + PACKAGE); a.shell('am start -W -n ' + PACKAGE + '/.ProbeActivity')
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0)); port = reservation.getsockname()[1]
            base = f'http://127.0.0.1:{port}'; key = f'rms-{mode}-{launch}'
            log_path = out / (key + '.log'); log = log_path.open('w')
            process = subprocess.Popen(['node', str(rms / 'rms.js'), '--port', str(port)], cwd=rms,
                stdout=log, stderr=subprocess.STDOUT)
            def request(path='', form=None, timeout=20):
                data = urllib.parse.urlencode(form).encode() if form is not None else None
                with urllib.request.urlopen(urllib.request.Request(base + path, data=data), timeout=timeout) as response:
                    if 'error=True' in response.url or 'frida_crash=True' in response.url:
                        raise Error('RMS redirected to an error page: ' + response.url)
                    return response.read().decode()
            try:
                for attempt in range(40):
                    try: home = request(timeout=2); break
                    except (OSError, TimeoutError): time.sleep(.2)
                else: raise Error('RMS did not serve the selected device')
                if PACKAGE not in home: raise Error('Owned target absent from RMS device list')
                request(form={'mobile_OS': 'Android', 'package': PACKAGE, 'mode': launch,
                    'frida_startup_script': '', 'api_selected': ''}, timeout=40)
                for attempt in range(30):
                    classes = request('/dump?choice=1&filter=io.github.kernelsuemulator&case=1', timeout=10)
                    if 'ProbeActivity' in classes: break
                    time.sleep(.3)
                else: raise Error('Owned class enumeration failed after app startup')
                if 'onCreate' not in request('/dump?choice=2', timeout=30):
                    raise Error('Owned method enumeration failed')
                agent = """Java.perform(()=>{Java.deoptimizeEverything();const A=Java.use('android.app.Activity');
const method=A.onResume.overload();method.implementation=function(){send('RMS_OWNED_JAVA:'+Process.id);return method.call(this);};
const address=Process.getModuleByName('libc.so').getExportByName('getpid');
const hook=Interceptor.attach(address,{onEnter(){send('RMS_OWNED_NATIVE:'+Process.arch);}});
new NativeFunction(address,'int',[])();hook.detach();send({event:'RMS_OWNED_OBJECT'});send('RMS_HOOKS_READY');});"""
                request('/load_frida_script', form={'frida_custom_script': agent})
                for _ in range(25):
                    if 'RMS_HOOKS_READY' in request('/console_output') + log_path.read_text(): break
                    time.sleep(.2)
                else: raise Error('Custom Java/native hooks were not armed')
                a.shell('am start -W -a android.intent.action.MAIN -c android.intent.category.HOME')
                for _ in range(25):
                    resumed = [line for line in a.shell('dumpsys activity activities').splitlines()
                               if re.search(r'(?:topResumedActivity|mResumedActivity|ResumedActivity):', line)]
                    if resumed and all(PACKAGE not in line for line in resumed): break
                    time.sleep(.2)
                else: raise Error('Owned Activity did not enter the background')
                m.open_app(args.instance, PACKAGE)
                markers = ('RMS_OWNED_NATIVE:arm64', 'RMS_OWNED_JAVA:', 'RMS_OWNED_OBJECT')
                for _ in range(25):
                    log.flush(); observed = request('/console_output') + log_path.read_text()
                    if all(marker in observed for marker in markers): break
                    time.sleep(.2)
                else: raise Error('Missing frontend hook output after resume')
                if 'Agent error:' in log_path.read_text():
                    raise Error('The frontend returned partial results with an agent error')
                return {'launch': launch, 'class_query_attempts': attempt + 1, 'class_and_methods': True,
                    'java_native_hooks': True, 'object_message': True, 'background_resume': True}
            finally:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
                log.close()
        try:
            for mode in (1, 0):
                a.su(f'/data/adb/ksud feature set 6 {mode}; /data/adb/ksud feature save')
                if medusa: case(f'medusa-{mode}', lambda: medusa_run(mode))
                if rms:
                    for launch in ('Attach', 'Spawn'):
                        case(f'rms-{mode}-{launch}', lambda: rms_run(mode, launch))
            report['passed'] = bool(report['cases']) and all(v['passed'] for v in report['cases'].values())
        finally:
            a.shell('am force-stop ' + PACKAGE)
            a.su(f'/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save')
            report['setting_restored'] = True; save_json(out / 'results.json', report); print(out / 'results.json')
    if not report['passed']: raise SystemExit(1)

if __name__ == '__main__':
    main()
