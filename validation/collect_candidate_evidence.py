"""Collect pinned GitHub README metadata as preliminary evidence, not ground truth."""
import base64
import concurrent.futures
import json
import subprocess
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
OUT = HERE / 'candidate_evidence'

def collect(repo):
    name, sha = repo['repository'], repo['commit']
    if not sha:
        return {'repository': name, 'status': 'no_commit'}
    api = f'https://api.github.com/repos/{name}/readme?ref={sha}'
    try:
        response = subprocess.run(['curl.exe', '--fail', '--silent', '--show-error', '--max-time', '30', '-H', 'User-Agent: CDAS-validation', '-H', 'Accept: application/vnd.github+json', api], capture_output=True, text=True, timeout=35)
        if response.returncode:
            return {'repository': name, 'commit': sha, 'status': 'unavailable', 'error': response.stderr.strip(), 'source': api}
        obj = json.loads(response.stdout)
        content = base64.b64decode(obj['content'], validate=False)
        filename = name.replace('/', '__') + '.readme'
        (OUT / filename).write_bytes(content)
        return {'repository': name, 'commit': sha, 'status': 'collected', 'source': obj['html_url'], 'path': filename, 'bytes': len(content)}
    except (HTTPError, URLError, TimeoutError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        return {'repository': name, 'commit': sha, 'status': 'unavailable', 'error': str(error), 'source': api}

def main():
    OUT.mkdir(exist_ok=True)
    repositories = json.loads((HERE / 'candidate_pins.json').read_text(encoding='utf-8'))['repositories']
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(collect, repositories))
    (OUT / 'index-attempt-2.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    print(f"Collected {sum(r['status'] == 'collected' for r in results)}/{len(results)} READMEs")

if __name__ == '__main__':
    main()
