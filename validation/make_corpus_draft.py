"""Compile candidate source evidence without asserting repository eligibility."""
import hashlib
import json
from pathlib import Path
import sys
import tomllib

HERE = Path(__file__).resolve().parent

def main():
    evidence = Path(sys.argv[1]).resolve()
    source = json.loads((HERE / 'candidate_pins.json').read_text(encoding='utf8'))
    captured = json.loads((evidence / 'index.json').read_text(encoding='utf8'))
    readmes = json.loads((HERE / 'candidate_evidence' / 'index-attempt-2.json').read_text(encoding='utf8'))
    result = []
    for repo in source['repositories']:
        row = dict(repo)
        row['reference_build'] = {'status': 'not_run', 'commands': None, 'prerequisites': None, 'expected_outcome': None}
        row['reference_test'] = {'status': 'not_run', 'commands': None, 'expected_counts': None}
        row['declared_metadata'] = {}
        row['evidence'] = [r for r in readmes if r['repository'] == repo['repository']]
        for item in captured:
            if item['repository'] != repo['repository']:
                continue
            entry = dict(item)
            if 'evidence_file' in entry:
                path = evidence / entry['evidence_file']
                data = path.read_bytes()
                entry['sha256'] = hashlib.sha256(data).hexdigest()
                entry['evidence_path'] = str(path)
                try:
                    if item['file'] == 'package.json':
                        package = json.loads(data.decode('utf-8-sig'))
                        row['declared_metadata']['node'] = {k: package[k] for k in ('engines', 'packageManager', 'scripts', 'workspaces') if k in package}
                    elif item['file'] == 'pyproject.toml':
                        package = tomllib.loads(data.decode('utf-8-sig'))
                        project = package.get('project', {})
                        row['declared_metadata']['python'] = {k: project[k] for k in ('requires-python', 'dependencies', 'optional-dependencies') if k in project}
                except (ValueError, UnicodeDecodeError, TypeError) as error:
                    entry['parse_error'] = str(error)
            row['evidence'].append(entry)
        result.append(row)
    out = {'schema': 'cdas.validation.corpus.draft.v1', 'status': 'candidate_only', 'notice': 'Declarations are not independent reference execution results. Eligibility and procedures remain unverified.', 'repositories': result}
    (HERE / 'corpus-draft.json').write_text(json.dumps(out, indent=2, ensure_ascii=False) + '\n', encoding='utf8')
    print(f"Prepared {len(result)} candidate records; no reference outcomes asserted")

if __name__ == '__main__':
    main()
