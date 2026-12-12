"""Fetch selected root declarations at immutable candidate commits; do not execute them."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
PATHS = {
    'python': ['pyproject.toml', 'setup.cfg', 'tox.ini', '.python-version', 'CONTRIBUTING.md'],
    'node': ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', '.nvmrc', 'CONTRIBUTING.md'],
    'dotnet': ['global.json', 'Directory.Build.props', 'Directory.Packages.props', 'BUILDING.md', 'CONTRIBUTING.md'],
    'cpp': ['CMakeLists.txt', 'CMakePresets.json', 'vcpkg.json', 'conanfile.py', 'CONTRIBUTING.md'],
}

def fetch(task):
    repo, name, output = task
    url = f"https://raw.githubusercontent.com/{repo['repository']}/{repo['commit']}/{quote(name)}"
    try:
        result = subprocess.run(['curl.exe', '--silent', '--show-error', '--location', '--max-time', '30', '--write-out', '\n%{http_code}', url], capture_output=True, timeout=35)
        data, _, code = result.stdout.rpartition(b'\n')
        record = {'repository': repo['repository'], 'commit': repo['commit'], 'file': name, 'url': url, 'curl_exit': result.returncode, 'http_status': code.decode('ascii', errors='replace')}
        if result.returncode == 0 and code == b'200':
            filename = repo['repository'].replace('/', '__') + '__' + name.replace('/', '_')
            (output / filename).write_bytes(data)
            record['evidence_file'] = filename
            record['bytes'] = len(data)
        elif result.stderr:
            record['error'] = result.stderr.decode('utf8', errors='replace').strip()
        return record
    except subprocess.TimeoutExpired:
        return {'repository': repo['repository'], 'commit': repo['commit'], 'file': name, 'url': url, 'error': 'timeout'}

def main():
    output = Path(sys.argv[1]).resolve()
    if output == HERE.parent or HERE.parent in output.parents:
        raise SystemExit('evidence directory must be outside the reviewed repository')
    output.mkdir(parents=True, exist_ok=False)
    repos = json.loads((HERE / 'candidate_pins.json').read_text(encoding='utf8'))['repositories']
    tasks = [(r, p, output) for r in repos if r['commit'] for p in PATHS[r['family']]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(fetch, tasks))
    (output / 'index.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf8')
    print(f"{sum(r.get('http_status') == '200' for r in results)} files collected from {len(tasks)} requests")

if __name__ == '__main__':
    main()
