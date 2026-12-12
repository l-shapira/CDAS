"""Turn a captured Node TAP reference into narrow, source-attributed comparisons."""
import hashlib
import json
from pathlib import Path
import re
import sys

def read_text(path):
    data = path.read_bytes()
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16')
    return data.decode('utf-8-sig')

def parse_summary(text):
    counts = {}
    for name in ('tests', 'pass', 'fail', 'skipped'):
        found = re.findall(r'^# ' + name + r' (\d+)\s*$', text, re.MULTILINE)
        if len(found) != 1:
            raise ValueError(f'expected exactly one TAP {name} summary, found {len(found)}')
        counts[name] = int(found[0])
    if counts['tests'] == 0:
        raise ValueError('zero tests does not establish a passing suite')
    return counts

def main():
    name, reference_log, reference_record, command_index, output = sys.argv[1:6]
    log, record = Path(reference_log), Path(reference_record)
    counts = parse_summary(read_text(log))
    reference = json.loads(record.read_text(encoding='utf-8-sig'))
    exit_code = reference['exit_code']
    if not isinstance(exit_code, int) or (counts['fail'] > 0 and exit_code == 0) or (counts['fail'] == 0 and exit_code != 0):
        raise ValueError('reference exit code and TAP failure count disagree')
    index = int(command_index)
    if index < 0:
        raise ValueError('command index must be nonnegative')
    source = str(log.resolve()) + '#sha256=' + hashlib.sha256(log.read_bytes()).hexdigest()
    checks = [
        {'tool': 'cdas_test', 'pointer': '/status', 'equals': 'EXECUTION_FAILED' if counts['fail'] else 'EXECUTED', 'source': source},
        {'tool': 'cdas_test', 'pointer': f'/commands/{index}/outcome', 'equals': 'EXITED', 'source': source},
        {'tool': 'cdas_test', 'pointer': f'/commands/{index}/exit_code', 'equals': exit_code, 'source': str(record.resolve())},
    ]
    checks.append({'tool': 'cdas_test', 'pointer': f'/commands/{index}/stdout', 'tap_counts': counts, 'source': source})
    with Path(output).open('x', encoding='utf8') as stream:
        stream.write(json.dumps({name: checks}, indent=2) + '\n')
    print(f'Created {len(checks)} assertions from a {counts["tests"]}-test reference')

if __name__ == '__main__':
    main()
