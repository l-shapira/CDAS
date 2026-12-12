"""Create isolated, committed local negative-test fixtures without executing them."""
import json
from pathlib import Path
import subprocess
import sys

FIXTURES = {
    'empty': {},
    'invalid-npm': {'package.json': '{not-valid-json\n'},
    'unsupported-go': {'go.mod': 'module example.invalid/fixture\n\ngo 1.22\n', 'main.go': 'package main\nfunc main() {}\n'},
    'failing-node-test': {'package.json': '{"name":"failing-fixture","version":"1.0.0","private":true,"scripts":{"test":"node --test test.cjs"}}\n', 'test.cjs': "const {test}=require('node:test'); const assert=require('node:assert/strict'); test('expected failure',()=>assert.equal(1,2));\n"},
    'failing-node-app': {'package.json': '{"name":"failing-app","version":"1.0.0","private":true,"main":"index.cjs","scripts":{"test":"node --test test.cjs"}}\n', 'index.cjs': 'module.exports = () => 1;\n', 'test.cjs': "const {test}=require('node:test'); const assert=require('node:assert/strict'); const actual=require('./index.cjs'); test('expected failure',()=>assert.equal(actual(),2));\n"},
    'failing-node-app-tap': {'package.json': '{"name":"failing-app-tap","version":"1.0.0","private":true,"main":"index.cjs","scripts":{"test":"node --test --test-reporter=tap test.cjs"}}\n', 'index.cjs': 'module.exports = () => 1;\n', 'test.cjs': "const {test}=require('node:test'); const assert=require('node:assert/strict'); const actual=require('./index.cjs'); test('expected failure',()=>assert.equal(actual(),2));\n"},
}

def run(root, *args):
    return subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=True).stdout.strip()

def main():
    parent = Path(sys.argv[1]).resolve()
    project = Path(__file__).resolve().parent.parent
    if parent == project or project in parent.parents:
        raise SystemExit('fixture directory must be external to CDAS')
    parent.mkdir(parents=True, exist_ok=False)
    repos = []
    for name, files in FIXTURES.items():
        root = parent / name
        root.mkdir()
        for filename, content in files.items():
            (root / filename).write_text(content, encoding='utf8')
        run(root, 'init', '-q')
        run(root, 'config', 'user.name', 'Validation Fixture')
        run(root, 'config', 'user.email', 'fixture@example.invalid')
        run(root, 'add', '--all')
        run(root, 'commit', '-qm', 'controlled fixture', '--allow-empty')
        repos.append({'repository': f'fixture/{name}', 'root': str(root), 'commit': run(root, 'rev-parse', 'HEAD')})
    (parent / 'manifest.json').write_text(json.dumps({'repositories': repos}, indent=2) + '\n', encoding='utf8')
    print(f'Created {len(repos)} controlled fixtures')

if __name__ == '__main__':
    main()
