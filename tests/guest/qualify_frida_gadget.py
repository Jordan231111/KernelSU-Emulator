#!/usr/bin/env python3
"""Qualify an existing NeoZygisk/ZygiskFrida setup using the owned probe APK.

Requires the matching ARM64 Gadget at /data/local/tmp/re.zyg.fri/libgadget.so.
Keeps existing target entries and restores the exact configuration bytes.
Cold boots affect only the explicitly selected lab instance.
"""
import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import frida
import frida_tools

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from ksu_emulator.common import ROOT, Error, save_json, sha256
from ksu_emulator.mumu import MuMu
from ksu_emulator.hardening import wait_hardening
from frida_context import context
from qualify_frida import bounded

PACKAGE = 'io.github.kernelsuemulator.probe'
FOLDER = '/data/local/tmp/re.zyg.fri'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instance', type=int, required=True)
    parser.add_argument('--cycles', type=int, default=30)
    args = parser.parse_args()
    m = MuMu(); a = m.connect(args.instance)
    paths = [FOLDER + '/config.json', FOLDER + '/libgadget.config.so']
    saved = {p: a.bytes('su -c ' + shlex.quote('cat ' + p)) for p in paths}
    config = json.loads(saved[paths[0]])
    if any(t.get('app_name') == PACKAGE for t in config['targets']):
        raise Error('The diagnostic package already has a Gadget target entry')
    original = re.search(r'^Value: ([01])$', a.su('/data/adb/ksud feature get 6'), re.M).group(1)
    apk = a.shell('pm path ' + PACKAGE)[8:]
    assert a.su('sha256sum ' + shlex.quote(apk)).split()[0] == sha256(ROOT / 'out/guest-tests/android/probe.apk')
    out = ROOT / 'out/audit' / ('frida-gadget-' + uuid.uuid4().hex[:12]);out.mkdir(parents=True)
    report = {'instance': args.instance, 'cases': {}, 'passed': False}
    bridge = (Path(frida_tools.__file__).parent / 'bridges/java.js').read_text()
    init = (ROOT / 'scripts/frida-android-init.js').read_text()
    source = bridge + '\nglobalThis.Java = bridge;\n' + init + '''
let frames = 0;
Interceptor.attach(Process.getModuleByName('libEGL.so').getExportByName('eglSwapBuffers'), {onEnter(){frames++;}});
rpc.exports = {
 ping() { return {pid: Process.id, arch: Process.arch, frames}; },
 java() { return new Promise(resolve => Java.perform(() => resolve({uid:Java.use('android.os.Process').myUid(),value:Java.use('java.lang.String').$new('gadget-owned').toString()}))); }
};
'''
    forward = None
    def write(path, data):
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / 'config';local.write_bytes(data)
            stage = '/data/local/tmp/ksu-gadget-' + uuid.uuid4().hex
            a.push(local, stage);a.su(f'chown 0:0 {stage}; chmod 644 {stage}; chcon u:object_r:system_file:s0 {stage}; mv {stage} {path}')
    def configure(enabled=True, wait=False):
        current = json.loads(saved[paths[0]])
        current['targets'].append({'app_name':PACKAGE,'enabled':enabled,'start_up_delay_ms':0,
          'injected_libraries':[{'path':FOLDER+'/libgadget.so'}],
          'child_gating':{'enabled':False,'mode':'freeze','injected_libraries':[]}})
        gadget = json.loads(saved[paths[1]])
        gadget['interaction'].update(type='listen',address='127.0.0.1',port=27043,on_load='wait' if wait else 'resume',on_port_conflict='fail')
        write(paths[0],json.dumps(current).encode());write(paths[1],json.dumps(gadget).encode())
    def endpoint():
        nonlocal forward
        forward=int(a.call('forward','tcp:0','tcp:27043').stdout)
        device=frida.get_device_manager().add_remote_device('127.0.0.1:'+str(forward))
        last=None
        for _ in range(50):
            try:
                processes=bounded(device.enumerate_processes,timeout=2)
                if len(processes)==1:return device,processes[0]
            except Exception as exc:last=exc
            time.sleep(.2)
        raise Error('Gadget endpoint unavailable: '+str(last))
    def disconnect():
        nonlocal forward
        if forward is not None:
            frida.get_device_manager().remove_remote_device('127.0.0.1:'+str(forward))
            a.call('forward','--remove','tcp:'+str(forward),check=False);forward=None
    def save():save_json(out/'results.json',report)
    try:
        for mode in (1,0):
            print('START shell mode',mode,flush=True)
            configure();a.su(f'/data/adb/ksud feature set 6 {mode}; /data/adb/ksud feature save')
            m.stop(args.instance);a=m.start(args.instance)
            assert wait_hardening(m,args.instance,'mumu-pro-1.9.2-arm64')['verified']
            assert not a.su('pidof uf-server',check=False), 'Stop the lab server before Gadget-only testing'
            row={'context':context(a),'server_running':False,'gadget_sha256':a.su('sha256sum '+FOLDER+'/libgadget.so').split()[0],
                 'module_hashes':a.su('sha256sum /data/adb/modules/zygisksu/lib64/libzygisk.so /data/adb/modules/zygiskfrida/zygisk/arm64-v8a.so')}
            report['cases'][str(mode)]=row;save()
            a.shell('am start -W -n '+PACKAGE+'/.ProbeActivity')
            device,process=endpoint();row['endpoint']={'name':process.name,'pid':process.pid}
            samples=[]
            for cycle in range(args.cycles):
                session=bounded(device.attach,process.pid);script=bounded(session.create_script,source)
                try:
                    bounded(script.load);java=bounded(script.exports_sync.java);time.sleep(.15);native=bounded(script.exports_sync.ping)
                    assert java['uid']>=10000 and java['value']=='gadget-owned' and native['arch']=='arm64'
                    samples.append(native)
                finally:bounded(script.unload);bounded(session.detach)
            row['cycles']=samples;assert sum(s['frames'] for s in samples)>10
            session=bounded(device.attach,process.pid);script=bounded(session.create_script,source);bounded(script.load)
            try:
                before=bounded(script.exports_sync.ping)
                a.shell('am start -W -a android.intent.action.MAIN -c android.intent.category.HOME');time.sleep(2)
                row['background_rpc']=bounded(script.exports_sync.java)
                row['native_resume']=m.open_app(args.instance,PACKAGE);time.sleep(1)
                row['resumed']=bounded(script.exports_sync.ping);assert row['resumed']['frames']>before['frames']
            finally:bounded(script.unload);bounded(session.detach)
            disconnect();device,reconnected=endpoint();assert reconnected.pid==process.pid;row['reconnected_same_pid']=True
            # Run the documented remote tracer/itrace/REPL commands as real CLI processes.
            cli_folder=out/f'cli-shell-{mode}'
            cmd=[sys.executable,str(ROOT/'tests/guest/qualify_frida_cli.py'),'--instance',str(args.instance),'--package',PACKAGE,'--remote','127.0.0.1:'+str(forward),'--seconds','3','--output',str(cli_folder)]
            with (out/f'shell-{mode}-cli.log').open('w') as log:code=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=150).returncode
            row['cli_exit']=code
            current=cli_folder/'results.json'
            row['cli_report']=json.loads(current.read_text());assert code==0 and all(v.get('passed',True) for v in row['cli_report']['cases'].values())
            disconnect();a.shell('am force-stop '+PACKAGE);configure(wait=True)
            a.shell('am start -n '+PACKAGE+'/.ProbeActivity')
            device,waiting=endpoint();spawned=bounded(device.spawn,['re.frida.Gadget']);assert spawned==waiting.pid
            session=bounded(device.attach,spawned);script=bounded(session.create_script,'rpc.exports={pid(){return Process.id}};');bounded(script.load)
            assert bounded(script.exports_sync.pid)==spawned
            bounded(device.resume,spawned);time.sleep(1);row['early_spawn_resume']={'pid':spawned,'gadget_identifier':'re.frida.Gadget','same_as_previous':spawned==process.pid}
            bounded(script.unload);bounded(session.detach);disconnect()
            a.shell('am force-stop '+PACKAGE);configure(enabled=False);a.shell('am start -W -n '+PACKAGE+'/.ProbeActivity')
            check=int(a.call('forward','tcp:0','tcp:27043').stdout)
            no_device=frida.get_device_manager().add_remote_device('127.0.0.1:'+str(check))
            try:
                try:bounded(no_device.enumerate_processes,timeout=3)
                except (frida.ServerNotRunningError,frida.TransportError,frida.OperationCancelledError):row['disabled_no_endpoint']=True
                else:raise Error('Gadget remains available after disabling and restarting the target')
            finally:
                frida.get_device_manager().remove_remote_device('127.0.0.1:'+str(check));a.call('forward','--remove','tcp:'+str(check),check=False)
            row['passed']=True;save();print('PASS shell mode',mode,flush=True)
        report['passed']=True
    except Exception as exc:
        report['error']=str(exc);raise
    finally:
        disconnect()
        for path,data in saved.items():write(path,data)
        a.su(f'/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save')
        a.shell('am force-stop '+PACKAGE)
        report['configuration_restored']=all(a.bytes('su -c '+shlex.quote('cat '+p))==data for p,data in saved.items())
        save();print(out/'results.json')


if __name__=='__main__':main()
