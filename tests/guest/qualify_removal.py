#!/usr/bin/env python3
"""Destructive maintenance qualification for an explicitly selected disposable lab.

Keeps owned userdata/system canaries and saved preferences through upgrade,
removal, stock cold boot and reinstall. Never select a primary installation.
"""
import argparse,sys,json,uuid,re,shlex
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src'))
from ksu_emulator.common import ROOT,save_json,sha256
from ksu_emulator.mumu import MuMu
from ksu_emulator.install import install,upgrade,verify
from ksu_emulator.hardening import harden_existing
from ksu_emulator.vendor import clean_vendor_root
from ksu_emulator.susfs import install_susfs
from ksu_emulator.removal import prepare_removal,apply_removal,decode_feature_preferences
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--instance',type=int,required=True)
parser.add_argument('--core',type=Path,required=True)
parser.add_argument('--susfs',type=Path,required=True)
parser.add_argument('--stock-defaults',action='store_true')
args=parser.parse_args()
m=MuMu();i=args.instance;a=m.connect(i);core=args.core.resolve();susfs=args.susfs.resolve()
ident=uuid.uuid4().hex[:10];data='/data/local/tmp/ksu-retain-'+ident;system='/system/etc/ksu-user-retain-'+ident
out=ROOT/'out/audit'/('full-removal-cycle-'+ident+'.json');r={'instance':i,'steps':{},'canary_paths':[data,system]}
def record(k,v):r['steps'][k]=v;save_json(out,r);print('DONE',k,flush=True)
original=int(re.search(r'^Value: ([01])$',a.su('/data/adb/ksud feature get 6'),re.M).group(1))
a.su(f"set -e; printf 'owned userdata {ident}' > {data}; chmod 644 {data}; mount -o remount,rw /system; printf 'unrelated system {ident}' > {system}; chmod 644 {system}; chcon u:object_r:system_file:s0 {system}; sync")
record('canaries_before',a.su(f'sha256sum {data} {system}').splitlines())
a.su('/data/adb/ksud feature set 6 0; /data/adb/ksud feature save; touch /data/adb/modules/mumu_susfs/disable')
record('features_before',decode_feature_preferences(a.bytes("su -c 'cat /data/adb/ksu/.feature_config'")))
record('shell_profile_before',json.loads(a.su('/data/adb/ksud profile get com.android.shell')))
record('upgrade',upgrade(m,i,core,experimental=True));a=m.connect(i)
record('disabled_after_upgrade',a.su('test -f /data/adb/modules/mumu_susfs/disable && echo disabled'))
record('plan',prepare_removal(m,i,core,stock_defaults=args.stock_defaults));plan=Path(r['steps']['plan']['plan'])
record('uninstall',apply_removal(m,i,plan));a=m.connect(i)
record('canaries_stock',a.shell(f'sha256sum {data} {system}').splitlines());assert r['steps']['canaries_stock']==r['steps']['canaries_before']
record('reinstall',install(m,i,core,experimental=True));a=m.connect(i)
record('features_reinstalled',decode_feature_preferences(a.bytes("su -c 'cat /data/adb/ksu/.feature_config'")))
assert r['steps']['features_reinstalled']==r['steps']['features_before']
record('shell_profile_reinstalled',json.loads(a.su('/data/adb/ksud profile get com.android.shell')));assert r['steps']['shell_profile_reinstalled']==r['steps']['shell_profile_before']
record('harden_reinstall',harden_existing(m,i,core,susfs,experimental=True));a=m.connect(i)
assert r['steps']['harden_reinstall']['susfs']['enabled'] is False
assert a.shell('getprop sys.ksu_mumu.susfs_ready')!='1'
record('canaries_reinstalled',a.su(f'sha256sum {data} {system}').splitlines());assert r['steps']['canaries_reinstalled']==r['steps']['canaries_before']
record('vendor_cleanup',clean_vendor_root(m,i,experimental=True));a=m.connect(i)
a.su('rm /data/adb/modules/mumu_susfs/disable');record('restore_susfs_enabled',install_susfs(m,i,susfs,True));a=m.connect(i)
a.su(f'/data/adb/ksud feature set 6 {original}; /data/adb/ksud feature save')
record('final',verify(m,i,root=True))
a.su(f'mount -o remount,rw /system; rm -f {data} {system}; sync')
m.stop(i);m.start(i)
r['passed']=True;save_json(out,r);print('FULL REMOVAL CYCLE PASSED',flush=True)
