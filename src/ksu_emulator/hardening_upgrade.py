"""Migrate reviewed hardening recipes on a stopped private system disk."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import tempfile
import time
import uuid
import zipfile
from pathlib import Path

from .build import download
from .common import ROOT, Error, save_json, sha256
from .disk import Ext4Tools
from .hardening import apply_text_patch, check_policy_compilation, recipe_hash, specification, wait_hardening
from .mumu import MuMu
from .offline import SystemVolume, guest_path
from .probe import GUEST_FINGERPRINTS, probe
from .profiles import HEX256, matches, repository_file


def partition_path(path: str) -> str:
    if path.startswith('/system/'):
        return guest_path(path[len('/system'):])
    if path.startswith('/vendor/'):
        return guest_path(path)
    raise Error('Unexpected hardening upgrade path: ' + path)


def upgrade_description(spec: dict, profile_id: str) -> dict:
    if not spec.get('upgrades'):
        raise Error('No reviewed migration exists for the installed hardening recipe')
    value = json.loads(repository_file(spec['upgrades']).read_text())
    if value.get('schema') != 1 or value.get('profile') != profile_id:
        raise Error('Invalid hardening migration description')
    if not value.get('from_recipes') or any(not matches(HEX256, h) for h in value['from_recipes']):
        raise Error('Hardening migration requires exact source recipes')
    expected_paths = {item['path'] for item in spec['files'] + spec.get('binary_repairs', [])}
    expected_paths.add(spec['policy_path'])
    expected_paths.update(('/system/etc/init/' if name.endswith('.rc') else '/system/etc/ksu-mumu-policy/') + name
                          for name in spec['boot_files'])
    if set(value.get('before_files', {})) != expected_paths:
        raise Error('Hardening migration must verify the entire installed recipe')
    for path, hashes in value['before_files'].items():
        partition_path(path)
        if not isinstance(hashes, list) or not hashes or any(not matches(HEX256, h) for h in hashes):
            raise Error('Invalid hardening migration fingerprint')
    changes = value.get('changes', [])
    patch_paths = {item['path'] for item in spec['files']}
    if (not isinstance(changes, list) or len(changes) != len(set(changes)) or
            spec['policy_path'] not in changes or not set(changes) <= patch_paths | {spec['policy_path']}):
        raise Error('Migration changes must name reviewed text patches or the compiled policy')
    if value.get('new_label') != {'/system/bin/am': 'u:object_r:shell_exec:s0',
                                '/system/bin/logwrapper': 'u:object_r:shell_exec:s0'}:
        raise Error('Unexpected hardening migration label')
    for recipe, overrides in value.get('source_overrides', {}).items():
        if recipe not in value['from_recipes'] or not set(overrides) <= set(value['changes']):
            raise Error('Invalid hardening migration source variant')
        if any(not isinstance(hashes, list) or not hashes or any(not matches(HEX256, h) for h in hashes)
               for hashes in overrides.values()):
            raise Error('Invalid hardening migration variant fingerprint')
    if value.get('offline_label_trees') != spec['offline_label_trees']:
        raise Error('Changing protected library trees needs a separate migration')
    return value


def source_fingerprints(description: dict, recipe: str) -> dict:
    return {**description['before_files'], **description.get('source_overrides', {}).get(recipe, {})}


def check_source(description: dict, state: dict, hashes: dict, receipt: str) -> None:
    if state.get('schema') != 2 or state.get('recipe_sha256') not in description['from_recipes']:
        raise Error('The installed hardening recipe has no reviewed migration')
    if receipt not in description['from_recipes']:
        raise Error('The prior offline library labels have no matching verified receipt')
    expected = source_fingerprints(description, state['recipe_sha256'])
    conflicts = [path for path, allowed in expected.items() if hashes.get(path) not in allowed]
    if conflicts:
        raise Error('Preserved modified or unknown hardening files; migration stopped: ' + ', '.join(conflicts))


def upgrade_hardening(mumu: MuMu, index: int, profile_id: str) -> dict:
    profile, spec = specification(profile_id)
    description = upgrade_description(spec, profile_id)
    mumu.validate_app(profile)
    adb = mumu.connect(index)
    measured = probe(adb, root=True)
    if any(measured.get(key) != profile[key] for key in GUEST_FINGERPRINTS):
        raise Error('Hardening migration requires the measured MuMu kernel')
    deadline = time.monotonic() + 75
    while True:
        health = adb.shell('getprop sys.ksu_mumu_policy.boot_health')
        fallback = adb.shell('getprop sys.ksu_mumu_policy.fallback')
        if health == 'passed' and not fallback and adb.su('cat /sys/fs/selinux/enforce') == '1':
            break
        if fallback or health == 'failed' or time.monotonic() >= deadline:
            raise Error('Resolve the existing enforcement/boot-health failure before migration')
        time.sleep(1)
    if mumu.settings(index).get('vmRootEnable') is not False:
        raise Error('Hardening migration requires disabled vendor root')
    state_path = '/system/etc/ksu-mumu-policy/state.json'
    label_receipt = '/system/etc/ksu-mumu-policy/offline-labels.sha256'
    state = json.loads(adb.su('cat ' + state_path))
    sums = adb.su('sha256sum ' + ' '.join(shlex.quote(p) for p in description['before_files']))
    hashes = {parts[1]: parts[0] for line in sums.splitlines() if len(parts := line.split()) == 2}
    check_source(description, state, hashes, adb.su('cat ' + label_receipt))
    # The new executable label is justified only for this stock wrapper.
    for wrapper, digest in {
        '/system/bin/am': '1db5dd2e6b805970474c3e58b170aacfa137b9575b233f0d7d3fc69ff9583c97',
        '/system/bin/logwrapper': '4ec0368129cd5a9f3425b74e86b2f6f5ccfec065cedd4acc3cc60e57f655508a',
    }.items():
        if adb.su('sha256sum ' + wrapper).split()[0] != digest:
            raise Error('Preserved a modified wrapper; its execution label was not changed: ' + wrapper)
        hashes[wrapper] = digest
    stock_spec = json.loads(repository_file(f'profiles/{profile_id}/restoration.json').read_text())
    stock_disk = mumu.resources / 'system.qcow2'
    if stock_disk.stat().st_size != stock_spec['stock_system_bytes'] or sha256(stock_disk) != stock_spec['stock_system_sha256']:
        raise Error('The stock restoration image differs from the reviewed MuMu image')
    tools = Ext4Tools()
    record_dir = ROOT / '.work/hardening-upgrades' / uuid.uuid4().hex
    record_dir.mkdir(parents=True)
    record_path = record_dir / 'record.json'
    record = {'schema': 1, 'instance': index, 'profile': profile_id, 'phase': 'verified-inputs',
              'from_recipe': state['recipe_sha256'], 'to_recipe': recipe_hash(spec), 'userdata_reset': False}
    save_json(record_path, record)
    stage = '/data/local/tmp/ksu-hardening-upgrade-' + uuid.uuid4().hex
    published = False
    disk = Path(mumu.info(index)['bundle_path']) / 'system.qcow2'
    backup = record_dir / 'original-system.qcow2'
    try:
        # Reference scratch is removed before extracting the working disk.
        with tempfile.TemporaryDirectory(dir=record_dir) as temp:
            work = Path(temp)
            stock = SystemVolume(stock_disk, work / 'reference', tools)
            original_policy = stock.read(partition_path(spec['policy_path']))
            if hashlib.sha256(original_policy).hexdigest() != spec['policy_before_sha256']:
                raise Error('Stock policy input failed its independent fingerprint')
            prepared_text = {
                item['path']: apply_text_patch(stock.read(partition_path(item['path'])), item, work)
                for item in spec['files'] if item['path'] in description['changes']
            }
        apk_path = download(spec['policy_tool']['apk'], ROOT / '.work/cache')
        with zipfile.ZipFile(apk_path) as apk:
            compiler = apk.read(spec['policy_tool']['member'])
        if hashlib.sha256(compiler).hexdigest() != spec['policy_tool']['sha256']:
            raise Error('Policy compiler fingerprint mismatch')
        adb.shell('mkdir -m 0700 ' + stage)
        with tempfile.TemporaryDirectory(dir=record_dir) as temp:
            for name, data in [('compiler', compiler), ('stock', original_policy),
                               ('rules', repository_file(spec['policy_rules']).read_bytes())]:
                local = Path(temp) / name
                local.write_bytes(data)
                adb.push(local, stage + '/' + name)
                if adb.su('sha256sum ' + stage + '/' + name).split()[0] != hashlib.sha256(data).hexdigest():
                    raise Error('Policy compiler input upload failed readback')
            adb.su(f'chmod 755 {stage}/compiler')
            result = adb.call('shell', 'su -c ' + shlex.quote(
                f'{stage}/compiler --load {stage}/stock --apply {stage}/rules --save {stage}/compiled'), check=False)
            check_policy_compilation(result)
            compiled = adb.bytes('su -c ' + shlex.quote('cat ' + stage + '/compiled'))
        if hashlib.sha256(compiled).hexdigest() not in {spec['compiled_policy_sha256'], *spec.get('equivalent_policy_sha256', [])}:
            raise Error('Migrated policy differs from the independently inspected result')
        adb.su('rm -rf ' + stage)
        mumu.stop(index)
        if disk.is_symlink() or not disk.is_file() or disk.stat().st_nlink != 1:
            raise Error('Expected an independent private system disk')
        record['original_system_sha256'] = sha256(disk)
        shutil.copy2(disk, backup)
        if sha256(backup) != record['original_system_sha256']:
            raise Error('Hardening rollback copy failed verification')
        with tempfile.TemporaryDirectory(dir=record_dir) as temp:
            work = Path(temp)
            volume = SystemVolume(disk, work / 'volume', tools, writable=True)
            # Recheck the source on the stopped disk, closing the preflight race.
            for path, expected in hashes.items():
                if volume.digest(partition_path(path)) != expected:
                    raise Error('Hardening inputs changed before publication: ' + path)
            stopped_state = json.loads(volume.read(partition_path(state_path)))
            if stopped_state != state:
                raise Error('Hardening state changed before publication')
            replacements = {**prepared_text, spec['policy_path']: compiled}
            state = {**state, 'recipe_sha256': record['to_recipe'], 'installed': {
                **state.get('installed', {}), **{p: hashlib.sha256(d).hexdigest() for p, d in replacements.items()}}}
            replacements[state_path] = (json.dumps(state, indent=2) + '\n').encode()
            replacements[label_receipt] = (record['to_recipe'] + '\n').encode()
            for path, data in replacements.items():
                volume.replace_file(partition_path(path), data)
            for path, label in description['new_label'].items():
                metadata = volume.metadata(partition_path(path))
                if not metadata or metadata['type'] != 'regular':
                    raise Error('Expected the stock am wrapper')
                metadata['xattrs']['security.selinux'] = (label.encode() + b'\0').hex()
                volume.set_metadata(partition_path(path), metadata)
            prepared = work / 'system.qcow2'
            volume.build(prepared)
            for path, data in replacements.items():
                if volume.digest(partition_path(path)) != hashlib.sha256(data).hexdigest():
                    raise Error('Final migration contents failed readback')
            if mumu.info(index)['state'] != 'stopped' or sha256(disk) != record['original_system_sha256']:
                raise Error('The selected system disk changed before publication')
            record['prepared_system_sha256'] = sha256(prepared)
            shutil.copymode(disk, prepared)
            os.replace(prepared, disk)
            published = True
        record['phase'] = 'published'
        save_json(record_path, record)
        mumu.start(index)
        result = wait_hardening(mumu, index, profile_id)
        if not result['verified']:
            raise Error('Migrated hardening did not complete an enforcing, healthy boot')
        record.update(phase='verified', result=result)
        save_json(record_path, record)
        return {'instance': index, 'upgraded_hardening': True, 'record': str(record_path), **result}
    except Exception as exc:
        try:
            if mumu.info(index)['state'] == 'running':
                mumu.connect(index).su('rm -rf ' + stage, check=False)
            mumu.stop(index)
            if published:
                if sha256(backup) != record['original_system_sha256']:
                    raise Error('Rollback disk fingerprint changed')
                rollback = disk.with_name('ksu-hardening-rollback-' + uuid.uuid4().hex + '.qcow2')
                shutil.copy2(backup, rollback)
                os.replace(rollback, disk)
                record['rolled_back'] = True
        finally:
            record.update(phase='failed', error=str(exc))
            save_json(record_path, record)
        raise Error(f'Hardening migration failed; instance {index} is stopped. Record: {record_path}. {exc}') from exc
