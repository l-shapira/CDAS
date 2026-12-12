"""Extract conservative testcase counts from a bounded JUnit XML artifact."""
from pathlib import Path
import json
import sys
import xml.etree.ElementTree as ET

def parse_junit(data):
    if len(data) > 10 * 1024 * 1024:
        raise ValueError('JUnit XML exceeds 10 MiB')
    upper = data.upper()
    if b'<!DOCTYPE' in upper or b'<!ENTITY' in upper:
        raise ValueError('DTD and entity declarations are not accepted')
    root = ET.fromstring(data)
    local = lambda element: element.tag.rsplit('}', 1)[-1] if isinstance(element.tag, str) else ''
    cases = [element for element in root.iter() if local(element) == 'testcase']
    if not cases:
        raise ValueError('no individual testcases found')
    counts = {'tests': len(cases), 'passed': 0, 'failed': 0, 'errors': 0, 'skipped': 0}
    for case in cases:
        statuses = {local(child) for child in case} & {'failure', 'error', 'skipped'}
        if len(statuses) > 1:
            raise ValueError('testcase has conflicting terminal states')
        status = next(iter(statuses), None)
        counts[{'failure': 'failed', 'error': 'errors', 'skipped': 'skipped', None: 'passed'}[status]] += 1
    return counts

def main():
    path = Path(sys.argv[1])
    print(json.dumps(parse_junit(path.read_bytes()), indent=2))

if __name__ == '__main__':
    main()
