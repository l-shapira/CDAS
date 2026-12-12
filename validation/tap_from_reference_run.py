"""Generate CDAS comparisons from a fully captured reference-runner TAP observation."""
import hashlib
import json
from pathlib import Path
import sys
from tap_reference import parse_summary

def main():
    name, record_path, command_index, output = sys.argv[1:5]
    path = Path(record_path)
    raw = path.read_bytes()
    data = json.loads(raw.decode('utf-8-sig'))
    if data.get('state') != 'native_command_observed' or data.get('cleanup') != 'absent':
        raise ValueError('reference was incomplete or cleanup was unverified')
    result = data['commands'][-1]
    if result.get('timedOut') or result.get('status') is None or result.get('guard_failure'):
        raise ValueError('reference command did not complete')
    counts = parse_summary(result['stdout'])
    code = result['status']
    if (counts['fail'] > 0 and code == 0) or (counts['fail'] == 0 and code != 0):
        raise ValueError('reference exit and TAP counts disagree')
    index = int(command_index)
    if index < 0:
        raise ValueError('command index must be nonnegative')
    source = str(path.resolve()) + '#sha256=' + hashlib.sha256(raw).hexdigest()
    checks = [
        {'tool': 'cdas_test', 'pointer': '/status', 'equals': 'EXECUTION_FAILED' if counts['fail'] else 'EXECUTED', 'source': source},
        {'tool': 'cdas_test', 'pointer': f'/commands/{index}/outcome', 'equals': 'EXITED', 'source': source},
        {'tool': 'cdas_test', 'pointer': f'/commands/{index}/exit_code', 'equals': code, 'source': source},
        {'tool': 'cdas_test', 'pointer': f'/commands/{index}/stdout', 'tap_counts': counts, 'source': source},
    ]
    with Path(output).open('x', encoding='utf8') as stream:
        stream.write(json.dumps({name: checks}, indent=2) + '\n')
    print(f'Created {len(checks)} assertions from a {counts["tests"]}-test reference')

if __name__ == '__main__':
    main()
