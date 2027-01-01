import copy
import unittest

from src.ksu_emulator.common import Error
from src.ksu_emulator.hardening import specification
from src.ksu_emulator.hardening import check_policy_compilation
from src.ksu_emulator.hardening_upgrade import check_source, source_fingerprints, upgrade_description


class HardeningUpgradeTests(unittest.TestCase):
    def test_zero_exit_with_dropped_policy_rule_is_rejected(self):
        from subprocess import CompletedProcess
        check_policy_compilation(CompletedProcess([], 0, b'', b''))
        for result in (CompletedProcess([], 0, b'', b'target type mumu_shared_fs does not exist\n'),
                       CompletedProcess([], 1, b'', b'')):
            with self.assertRaisesRegex(Error, 'Policy compilation failed'):
                check_policy_compilation(result)

    def setUp(self):
        _, spec = specification()
        self.description = upgrade_description(spec, 'mumu-pro-1.9.2-arm64')
        self.state = {'schema': 2, 'recipe_sha256': self.description['from_recipes'][0]}
        self.hashes = {p: allowed[0] for p, allowed in self.description['before_files'].items()}
        self.receipt = self.state['recipe_sha256']

    def test_current_and_historical_reviewed_serializations(self):
        policy = '/vendor/etc/selinux/precompiled_sepolicy'
        for recipe in self.description['from_recipes']:
            expected = source_fingerprints(self.description, recipe)
            for digest in expected[policy]:
                with self.subTest(recipe=recipe, digest=digest):
                    state = {**self.state, 'recipe_sha256': recipe}
                    hashes = {**{p: values[0] for p, values in expected.items()}, policy: digest}
                    check_source(self.description, state, hashes, recipe)

    def test_unknown_changes_and_unverified_library_labels_are_preserved(self):
        for path in self.hashes:
            with self.subTest(path=path):
                altered = {**self.hashes, path: '0' * 64}
                with self.assertRaisesRegex(Error, 'Preserved modified'):
                    check_source(self.description, self.state, altered, self.receipt)
        with self.assertRaisesRegex(Error, 'offline library labels'):
            check_source(self.description, self.state, self.hashes, '0' * 64)
        with self.assertRaisesRegex(Error, 'no reviewed migration'):
            check_source(self.description, {'schema': 2, 'recipe_sha256': '0' * 64}, self.hashes, self.receipt)

    def test_migration_cannot_omit_an_installed_recipe_file(self):
        from unittest.mock import patch
        _, spec = specification()
        bad = copy.deepcopy(self.description)
        bad['before_files'].pop(next(iter(bad['before_files'])))
        with patch('src.ksu_emulator.hardening_upgrade.json.loads', return_value=bad):
            with self.assertRaisesRegex(Error, 'entire installed recipe'):
                upgrade_description(spec, 'mumu-pro-1.9.2-arm64')

    def test_migration_refuses_undeclared_binary_or_duplicate_changes(self):
        from unittest.mock import patch
        _, spec = specification()
        for extra in ('/system/build.prop', '/system/bin/nemu_sys_opt', self.description['changes'][0]):
            bad = copy.deepcopy(self.description)
            bad['changes'].append(extra)
            with self.subTest(extra=extra), patch('src.ksu_emulator.hardening_upgrade.json.loads', return_value=bad):
                with self.assertRaisesRegex(Error, 'reviewed text patches'):
                    upgrade_description(spec, 'mumu-pro-1.9.2-arm64')
