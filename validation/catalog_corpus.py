"""Catalog pinned checkout declarations without running project code or asserting outcomes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

NAMES = {'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', '.nvmrc', '.node-version', 'pyproject.toml', 'setup.py', 'setup.cfg', 'requirements.txt', 'uv.lock', 'poetry.lock', 'pdm.lock', 'pipfile', 'pipfile.lock', 'tox.ini', '.python-version', 'runtime.txt', 'global.json', 'directory.build.props', 'directory.packages.props', 'packages.lock.json', 'cmakelists.txt', 'cmakepresets.json', 'makefile', 'vcpkg.json', 'conanfile.py', 'go.mod', 'cargo.toml', 'pom.xml', 'build.gradle', 'build.gradle.kts'}
DOCS = {'readme.md', 'readme.rst', 'readme', 'contributing.md', 'building.md', 'development.md'}

def parse_gitlink_status(expected, output):
    """Compare git submodule status with indexed gitlinks without running project code."""
    observed = {}
    for line in output.splitlines():
        match = re.match(r'^([- +U])([0-9a-f]{40})\s+(.+?)(?:\s+\([^)]*\))?$', line)
        if not match:
            if line.strip():
                raise ValueError(f'unparseable git submodule status line: {line[:300]}')
            continue
        marker, commit, path = match.groups()
        observed[path] = {'commit': commit, 'marker': marker}
    entries = []
    for path, expected_commit in sorted(expected.items()):
        actual = observed.get(path)
        marker = actual['marker'] if actual else '-'
        commit = actual['commit'] if actual else None
        entries.append({'path': path, 'expected_commit': expected_commit, 'actual_commit': commit, 'marker': marker,
                        'status': 'verified' if marker == ' ' and commit == expected_commit else 'missing' if marker == '-' else 'mismatch'})
    extra = sorted(set(observed) - set(expected))
    if extra:
        raise ValueError(f'git submodule status has paths absent from index: {extra[:10]}')
    return entries

def catalog(repo):
    root = Path(repo['root'])
    head = subprocess.run(['git', '-C', str(root), 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=120, check=True).stdout.strip()
    dirty = subprocess.run(['git', '-c', 'core.longpaths=true', '-c', 'core.fsmonitor=false', '-C', str(root), 'status', '--porcelain', '--untracked-files=all'], capture_output=True, text=True, timeout=120, check=True).stdout
    if head != repo['commit'] or dirty:
        raise ValueError('checkout is dirty or differs from pinned commit')
    args = ['git', '-c', 'core.fsmonitor=false', '-C', str(root), 'ls-files', '-z']
    result = subprocess.run(args, capture_output=True, timeout=120, check=True)
    paths = [os.fsdecode(value) for value in result.stdout.split(b'\0') if value]
    selected = [p for p in paths if Path(p).name.lower() in NAMES | DOCS or p.lower().endswith(('.csproj', '.fsproj', '.sln', '.slnx')) or p.lower().startswith('.github/workflows/') and p.lower().endswith(('.yml', '.yaml'))]
    modules = subprocess.run(['git', '-C', str(root), 'ls-files', '--stage'], capture_output=True, text=True, timeout=120, check=True).stdout
    expected_gitlinks = {}
    for line in modules.splitlines():
        match = re.match(r'^160000 ([0-9a-f]{40}) 0\t(.+)$', line)
        if match:
            expected_gitlinks[match.group(2)] = match.group(1)
    module_status = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-C', str(root), 'submodule', 'status'], capture_output=True, text=True, timeout=120, check=True).stdout
    gitlink_entries = parse_gitlink_status(expected_gitlinks, module_status)
    submodules_complete = all(entry['status'] == 'verified' for entry in gitlink_entries) and len(gitlink_entries) == len(expected_gitlinks)
    completeness = 'complete' if submodules_complete and expected_gitlinks else 'complete_no_gitlinks' if not expected_gitlinks else 'incomplete_submodules'
    row = {'repository': repo['repository'], 'commit': repo['commit'], 'root': str(root), 'tracked_paths': len(paths), 'submodules_declared': len(expected_gitlinks), 'submodules': gitlink_entries, 'source_completeness': completeness, 'source_files_matched': len(selected), 'truncated': len(selected) > 500, 'files': [], 'eligibility': 'unverified', 'reference_build': {'status': 'not_run'}, 'reference_test': {'status': 'not_run'}}
    for name in sorted(selected)[:500]:
        path = root / name
        entry = {'path': name, 'source': f"https://github.com/{repo['repository']}/blob/{repo['commit']}/{name}"}
        try:
            if path.is_symlink() or not path.is_file():
                entry['status'] = 'not_regular_file'
            elif path.stat().st_size > 1024 * 1024:
                entry['status'] = 'too_large'
            else:
                data = path.read_bytes()
                entry.update(status='captured', bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                low = Path(name).name.lower()
                if low == 'package.json':
                    obj = json.loads(data.decode('utf-8-sig'))
                    entry['declarations'] = {k: obj[k] for k in ('name', 'engines', 'packageManager', 'scripts', 'workspaces', 'dependencies', 'devDependencies') if k in obj}
                elif low == 'pyproject.toml':
                    obj = tomllib.loads(data.decode('utf-8-sig'))
                    entry['declarations'] = {k: obj[k] for k in ('project', 'build-system') if k in obj}
                    tool = obj.get('tool', {})
                    if isinstance(tool, dict):
                        entry['test_tool_declarations'] = {k: tool[k] for k in ('tox', 'pytest', 'poetry', 'pdm', 'uv') if k in tool}
                elif low == 'global.json':
                    entry['declarations'] = json.loads(data.decode('utf-8-sig'))
                elif low in DOCS or name.lower().startswith('.github/workflows/'):
                    text = data.decode('utf-8-sig', errors='replace')
                    lines = text.splitlines()
                    entry['candidate_lines'] = [{'line': i + 1, 'text': line[:500]} for i, line in enumerate(lines) if re.search(r'\b(test|tests|build|install|contribut|prerequisit|python|node|dotnet|cmake|npm|pytest|tox|uv|runtime|sdk)\b|^\s*(?:-\s*)?run\s*:', line, re.I)][:80]
        except (OSError, ValueError, UnicodeError, TypeError) as error:
            entry['status'] = 'unreadable_or_unparsed'
            entry['error'] = str(error)
        row['files'].append(entry)
    return row

def main():
    acquisition, output = map(Path, sys.argv[1:3])
    batch = json.loads(acquisition.read_text(encoding='utf8'))
    result = []
    for repo in batch['results']:
        if repo['status'] != 'acquired':
            result.append({'repository': repo['repository'], 'commit': repo['commit'], 'eligibility': 'unverified', 'status': 'acquisition_incomplete', 'reason': repo.get('error')})
            continue
        try:
            result.append(catalog(repo))
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            result.append({'repository': repo['repository'], 'commit': repo['commit'], 'eligibility': 'unverified', 'status': 'catalog_incomplete', 'reason': str(error)})
    with output.open('x', encoding='utf8') as stream:
        stream.write(json.dumps({'schema': 'cdas.validation.source-catalog.v1', 'acquisition_state': batch['state'], 'repositories': result}, ensure_ascii=False, indent=2, default=str) + '\n')
    print(f'Cataloged {len(result)} records; eligibility and native outcomes remain unverified')

if __name__ == '__main__':
    main()
