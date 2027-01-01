#!/usr/bin/env python3
"""Apply the qualified RMS 1.5.25 / Frida 17.32.3 MuMu compatibility changes.

The caller selects the installed package directory. Configuration, custom scripts
and existing logs are not edited. Unknown source changes cause an early refusal.
"""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import frida
import frida_tools

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    'rms.js': ('441504519427a8d51fad12db35f598c48a3e03eebaf47e10f37dfe8621608918', 'd39273f8707d4970d39ec51574fe1f903b382bf86b23911a9d42e07d2e3bf203'),
    'agent/RMS_core.js': ('abfa06824748b3c0e825a2dfe30f54c4d87b73b3fb5f34204f63dff546926ce9', 'b37ed68658843997cb9df012598604acb066a47d761047596cd4bd85e053f180'),
}
PRIOR_AGENT = '38e7b23b1550512048b2568aaeb24fdf1214edeacb8771f892324f5d355dc35d'
BRIDGE = '7050f05ab4f1c52573673727e62f2cbc7e0fd8e5def52fcd18fd90bbd18a8f2f'

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('rms_directory', type=Path)
    args = p.parse_args()
    directory = args.rms_directory.expanduser().resolve()
    if json.loads((directory / 'package.json').read_text())['version'] != '1.5.25':
        raise SystemExit('Expected RMS 1.5.25; review newer source before patching')
    if frida.__version__ != '17.32.3' or importlib.metadata.version('frida-tools') != '14.13.2':
        raise SystemExit('Select the qualified Frida 17.32.3 / tools 14.13.2 Python')
    if json.loads((directory / 'node_modules/frida/package.json').read_text())['version'] != '17.32.3':
        raise SystemExit('Install and verify the matching Frida Node 17.32.3 dependency first')
    bridge = Path(frida_tools.__file__).parent / 'bridges/java.js'
    if digest(bridge) != BRIDGE:
        raise SystemExit('Run the qualified Java bridge repair first; refusing an unknown bridge')
    states = []
    prior_agent = False
    for name, (before, after) in SOURCES.items():
        value = digest(directory / name)
        prior = name == 'agent/RMS_core.js' and value == PRIOR_AGENT
        prior_agent |= prior
        if value not in (before, after) and not prior:
            raise SystemExit('Unknown local source changes; preserved: ' + name)
        states.append(value == after or prior)
    if any(states) and not all(states):
        raise SystemExit('Mixed source state; inspect retained .before-mumu backups before retrying')
    if not all(states):
        command = ['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', str(ROOT / 'patches/rms-mumu-compat.patch')]
        subprocess.run([*command, '--dry-run'], cwd=directory, check=True)
        for name, (before, _) in SOURCES.items():
            source = directory / name
            backup = source.with_name(source.name + '.before-mumu')
            if backup.exists() and digest(backup) != before:
                raise SystemExit('Preserving a different existing backup: ' + str(backup))
            if not backup.exists():
                shutil.copy2(source, backup)
        subprocess.run(command, cwd=directory, check=True)
    elif prior_agent:
        command = ['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i',
                   str(ROOT / 'patches/rms-mumu-class-enumeration.patch')]
        subprocess.run([*command, '--dry-run'], cwd=directory, check=True)
        subprocess.run(command, cwd=directory, check=True)
    for name, (_, expected) in SOURCES.items():
        if digest(directory / name) != expected:
            raise SystemExit('Patched source hash mismatch: ' + name)
    generated = directory / 'agent/mumu-java-bridge.js'
    generated.write_text(bridge.read_text() + '\nexport default bridge;\n')
    target = directory / 'agent/compiled_RMS_core.js'
    backup = target.with_name(target.name + '.before-mumu')
    if target.exists() and not backup.exists():
        shutil.copy2(target, backup)
    with tempfile.TemporaryDirectory(prefix='rms-mumu-', dir=directory / 'agent') as tmp:
        output = Path(tmp) / 'agent.js'
        subprocess.run([sys.executable, '-c', 'from frida_tools.compiler import main; main()',
                        'agent/RMS_core.js', '-o', str(output), '-c', '-S'], cwd=directory, check=True)
        if output.stat().st_size < 1000:
            raise SystemExit('Refusing an empty/incomplete agent')
        os.replace(output, target)
    print(json.dumps({'rms': str(directory), 'agent_sha256': digest(target),
                      'java_bridge_sha256': digest(bridge), 'behavior_tested': False,
                      'note': 'Run the owned-target qualification separately'}, indent=2))

if __name__ == '__main__':
    main()
