"""Read-only audit of Git LFS pointers in pinned corpus checkouts."""
import json
from pathlib import Path
import subprocess
import sys

POINTER = b'version https://git-lfs.github.com/spec/v1\n'

def audit(repo):
    root = Path(repo['root'])
    command = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-C', str(root), 'lfs', 'ls-files', '--name-only'], capture_output=True, text=True, timeout=180)
    if command.returncode:
        return {'repository': repo['repository'], 'commit': repo['commit'], 'status': 'audit_error', 'error': command.stderr[-1000:], 'files': []}
    files = []
    for name in (line.strip() for line in command.stdout.splitlines() if line.strip()):
        path = root / name
        try:
            with path.open('rb') as stream:
                header = stream.read(1024)
            pointer = header.startswith(POINTER)
            files.append({'path': name, 'status': 'pointer_not_materialized' if pointer else 'materialized', 'bytes_read': len(header)})
        except OSError as error:
            files.append({'path': name, 'status': 'missing_or_unreadable', 'error': str(error)})
    return {'repository': repo['repository'], 'commit': repo['commit'], 'root': str(root), 'status': 'audited', 'lfs_file_count': len(files), 'pointer_not_materialized': sum(item['status'] == 'pointer_not_materialized' for item in files), 'missing_or_unreadable': sum(item['status'] == 'missing_or_unreadable' for item in files), 'files': files}

def main():
    acquisition, output = map(Path, sys.argv[1:3])
    batch = json.loads(acquisition.read_text(encoding='utf-8-sig'))
    rows = [audit(repo) if repo['status'] == 'acquired' else {'repository': repo['repository'], 'commit': repo['commit'], 'status': 'source_acquisition_incomplete', 'error': repo.get('error'), 'files': []} for repo in batch['results']]
    report = {'schema': 'cdas.validation.lfs-audit.v1', 'method': 'git lfs ls-files plus pointer-header inspection; no LFS objects downloaded', 'repositories': rows, 'summary': {'repositories': len(rows), 'audit_errors': sum(row['status'] == 'audit_error' for row in rows), 'incomplete_sources': sum(row['status'] == 'source_acquisition_incomplete' for row in rows), 'lfs_files': sum(row.get('lfs_file_count', 0) for row in rows), 'unmaterialized_pointers': sum(row.get('pointer_not_materialized', 0) for row in rows), 'missing_or_unreadable': sum(row.get('missing_or_unreadable', 0) for row in rows)}}
    with output.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps(report['summary']))

if __name__ == '__main__':
    main()
