import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from catalog_corpus import catalog, parse_gitlink_status

class Catalog(unittest.TestCase):
    def test_gitlink_status_requires_exact_initialized_commit(self):
        sha = 'a' * 40
        expected = {'deps/child': sha}
        self.assertEqual(parse_gitlink_status(expected, f' {sha} deps/child (v1.0)')[0]['status'], 'verified')
        self.assertEqual(parse_gitlink_status(expected, f'-{sha} deps/child')[0]['status'], 'missing')
        self.assertEqual(parse_gitlink_status(expected, f'+{"b" * 40} deps/child')[0]['status'], 'mismatch')

    def test_records_declarations_and_rejects_dirty_checkout(self):
        parent = Path(os.environ['CDAS_TEMP_DIR'])
        root = Path(tempfile.mkdtemp(prefix='cdas-catalog-test-', dir=parent))
        def git(*args):
            return subprocess.run(['git', '-C', str(root), *args], capture_output=True, text=True, check=True).stdout.strip()
        git('init', '-q'); git('config', 'user.name', 'Fixture'); git('config', 'user.email', 'fixture@example.invalid')
        (root / 'package.json').write_text(json.dumps({'name': 'fixture', 'scripts': {'test': 'node --test'}}), encoding='utf8')
        git('add', 'package.json'); git('commit', '-qm', 'fixture')
        record = catalog({'root': str(root), 'repository': 'local/fixture', 'commit': git('rev-parse', 'HEAD')})
        self.assertEqual(record['eligibility'], 'unverified')
        self.assertEqual(record['reference_test']['status'], 'not_run')
        self.assertEqual(record['files'][0]['declarations']['scripts']['test'], 'node --test')
        (root / 'package.json').write_text('{}', encoding='utf8')
        with self.assertRaises(ValueError):
            catalog({'root': str(root), 'repository': 'local/fixture', 'commit': record['commit']})

if __name__ == '__main__':
    unittest.main()
