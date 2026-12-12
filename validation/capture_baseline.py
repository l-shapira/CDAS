"""Capture hashes of Git-visible source files without copying their contents."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent

def git(*args):
    return subprocess.run(['git', *args], cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

def main():
    target = Path(sys.argv[1]).resolve()
    if target == ROOT or ROOT in target.parents:
        raise SystemExit('baseline must be outside the reviewed repository')
    target.mkdir(parents=True, exist_ok=True)
    files = git('ls-files', '-z', '--cached', '--others', '--exclude-standard').split(b'\0')
    entries = []
    for raw in sorted(set(filter(None, files))):
        name = os.fsdecode(raw)
        if name.replace('\\', '/').startswith('validation/'):
            continue
        path = ROOT / name
        try:
            if path.is_symlink():
                entries.append({'path': name, 'type': 'symlink', 'target': os.readlink(path)})
            elif path.is_file():
                before = path.stat()
                digest = hashlib.sha256()
                with path.open('rb') as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(block)
                after = path.stat()
                entries.append({'path': name, 'size': after.st_size, 'sha256': digest.hexdigest(), 'stable_read': before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns})
            else:
                entries.append({'path': name, 'type': 'missing_or_other'})
        except OSError as exc:
            entries.append({'path': name, 'error': str(exc)})
    data = {'captured_unix': time.time(), 'head': git('rev-parse', 'HEAD').decode().strip(), 'branch': git('branch', '--show-current').decode().strip(), 'files': entries}
    (target / 'baseline-hashes.json').write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    (target / 'git-status.txt').write_bytes(git('status', '--porcelain=v1', '-uall'))
    print(f"Captured {len(entries)} Git-visible paths; {sum('error' in e or e.get('stable_read') is False for e in entries)} read errors or changes")

if __name__ == '__main__':
    main()
