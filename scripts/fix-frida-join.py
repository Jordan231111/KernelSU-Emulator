#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Repair frida-tools 14.13.2 portal-option initialization in a selected environment."""
import hashlib
import importlib.metadata
from pathlib import Path

import frida_tools

ORIGINAL = "845af8f1cd3ea6a4d5106e306ec2f443bafbcf4cb2bb751f9020d44e682b8493"
BEFORE = """            ConsoleApplication.__init__(self, await_ctrl_c)
            self._parsed_options: MutableMapping[str, Any] = {}
"""
AFTER = """            self._parsed_options: MutableMapping[str, Any] = {}
            ConsoleApplication.__init__(self, await_ctrl_c)
"""


def main():
    if importlib.metadata.version("frida-tools") != "14.13.2":
        raise SystemExit("This correction targets frida-tools 14.13.2")
    path = Path(frida_tools.__file__).parent / "join.py"
    data = path.read_text()
    normalized = data.replace(AFTER, BEFORE)
    if hashlib.sha256(normalized.encode()).hexdigest() != ORIGINAL or normalized.count(BEFORE) != 1:
        raise SystemExit("Unrecognized portal client source; retained unchanged: " + str(path))
    fixed = normalized.replace(BEFORE, AFTER, 1)
    if data == fixed:
        print("Portal join correction already present: " + str(path))
        return
    backup = path.with_name("join.py.before-mumu-" + ORIGINAL[:12])
    if backup.exists() and hashlib.sha256(backup.read_bytes()).hexdigest() != ORIGINAL:
        raise SystemExit("Unexpected backup contents; retained unchanged: " + str(backup))
    if not backup.exists():
        backup.write_text(normalized)
    path.write_text(fixed)
    print("Portal options initialized before ConsoleApplication parses them: " + str(path))


if __name__ == "__main__":
    main()
