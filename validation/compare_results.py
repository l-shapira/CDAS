"""Evaluate explicit, source-attributed JSON-pointer expectations against captured MCP output."""
import csv
import json
import math
from pathlib import Path
import statistics
import sys
from tap_reference import parse_summary

def same_json(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same_json(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same_json(x, y) for x, y in zip(a, b))
    return a == b

def pointer_get(obj, pointer):
    if pointer == '':
        return obj
    if not isinstance(pointer, str) or not pointer.startswith('/'):
        raise ValueError('invalid JSON pointer')
    for part in pointer[1:].split('/'):
        key = part.replace('~1', '/').replace('~0', '~')
        obj = obj[int(key)] if isinstance(obj, list) else obj[key]
    return obj

def evaluate(run, expectation):
    result = {'tool': expectation.get('tool'), 'pointer': expectation.get('pointer'), 'source': expectation.get('source'), 'status': 'inconclusive'}
    operators = [name for name in ('equals', 'contains', 'tap_counts') if name in expectation]
    if not expectation.get('source') or len(operators) != 1:
        result['reason'] = 'missing independently sourced expectation'
        return result
    try:
        recorded = json.loads((Path(run) / (expectation['tool'] + '.json')).read_text(encoding='utf8'))
        texts = [item['text'] for item in recorded['content'] if item.get('type') == 'text']
        payload = json.loads(texts[0])
        documented = {'BLOCKED', 'NEEDS_SPECIFICATION', 'BUILT_UNAPPROVED', 'AWAITING_APPROVAL', 'RESOURCE_LIMIT', 'NOT_APPLICABLE', 'EXECUTED', 'EXECUTION_FAILED'}
        if recorded.get('isError') and not (expectation['tool'] in ('cdas_build', 'cdas_test') and payload.get('status') in documented):
            raise ValueError('MCP tool reported an unclassified error')
        actual = pointer_get(payload, expectation['pointer'])
        operator = operators[0]
        if operator == 'equals':
            expected = expectation['equals']
            matches = same_json(actual, expected)
            repeat_value = actual
        elif operator == 'contains':
            expected = expectation['contains']
            matches = isinstance(actual, str) and isinstance(expected, str) and expected in actual
            repeat_value = matches
        else:
            expected = expectation['tap_counts']
            repeat_value = parse_summary(actual)
            matches = same_json(repeat_value, expected)
        result.update(actual=actual, expected=expected, operator=operator, repeat_value=repeat_value, status='match' if matches else 'mismatch')
    except (OSError, KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
        result['reason'] = str(exc)
    return result

def repeatability(results):
    groups = {}
    for row in results:
        groups.setdefault(row['repository'], []).append(row)
    summary = []
    for repo, runs in sorted(groups.items()):
        record = {'repository': repo, 'runs': len(runs), 'scope': 'only configured JSON pointers', 'status': 'inconclusive'}
        if len(runs) >= 2 and all(row['assessment'] != 'inconclusive' and row['checks'] for row in runs):
            observations = [{(c['tool'], c['pointer'], c.get('operator'), json.dumps(c.get('expected'), sort_keys=True)): c.get('repeat_value', c.get('actual')) for c in row['checks']} for row in runs]
            first = observations[0]
            record['status'] = 'repeatable' if all(o.keys() == first.keys() and all(same_json(first[k], o[k]) for k in first) for o in observations[1:]) else 'different'
        summary.append(record)
    return summary

def main():
    batch_path, expectations_path, output = map(Path, sys.argv[1:4])
    batch = json.loads(batch_path.read_text(encoding='utf-8-sig'))
    expectations = json.loads(expectations_path.read_text(encoding='utf-8-sig'))
    output = output.resolve()
    for run in batch.get('results', []):
        if run.get('root'):
            source = Path(run['root']).resolve()
            if output == source or source in output.parents:
                raise ValueError('comparison output must be outside the reviewed repository')
    output.mkdir(parents=True, exist_ok=False)
    results = []
    timings = {}
    for run in batch.get('results', []):
        repo = run.get('repository')
        checks = expectations.get(repo, [])
        evaluations = [evaluate(run['run'], check) for check in checks] if run.get('run') else []
        comparable = run.get('state') in ('discovery_captured', 'execution_responses_captured')
        assessment = 'inconclusive' if not comparable or not checks or any(c['status'] == 'inconclusive' for c in evaluations) else 'mismatch' if any(c['status'] == 'mismatch' for c in evaluations) else 'expectations_match'
        results.append({'repository': repo, 'iteration': run.get('iteration'), 'state': run.get('state'), 'checks': evaluations, 'assessment': assessment})
        for stage in run.get('stages', []):
            if 'mcp_elapsed_ms' in stage:
                timings.setdefault(stage['tool'], []).append(stage['mcp_elapsed_ms'])
    counts = {label: sum(r['assessment'] == label for r in results) for label in ('expectations_match', 'mismatch', 'inconclusive')}
    (output / 'comparison.json').write_text(json.dumps({'batch_state': batch.get('state'), 'run_count': len(results), 'assessment_counts': counts, 'repeatability': repeatability(results), 'results': results}, indent=2) + '\n', encoding='utf8')
    lines = ['# Captured-run comparison', '', f"Batch state: {batch.get('state', 'unknown')}", '', 'These comparisons cover only the listed source-attributed assertions. They do not establish end-to-end success.', '', '| Repository | Iteration | Run state | Assertion assessment |', '| --- | ---: | --- | --- |']
    for row in results:
        safe = lambda value: str(value).replace('|', '\\|').replace('\n', ' ')
        lines.append(f"| {safe(row['repository'])} | {safe(row['iteration'])} | {safe(row['state'])} | {safe(row['assessment'])} |")
    (output / 'comparison.md').write_text('\n'.join(lines) + '\n', encoding='utf8')
    with (output / 'performance.csv').open('w', newline='', encoding='utf8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['tool', 'samples', 'minimum_call_ms', 'median_call_ms', 'p95_call_ms', 'maximum_call_ms'])
        for tool, values in sorted(timings.items()):
            values.sort()
            writer.writerow([tool, len(values), values[0], statistics.median(values), values[math.ceil(len(values) * .95) - 1] if len(values) >= 20 else '', values[-1]])
    print(f"Compared {len(results)} runs; missing expectations remain inconclusive")

if __name__ == '__main__':
    main()
