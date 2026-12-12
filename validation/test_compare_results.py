import json
from pathlib import Path
import tempfile
import unittest
from compare_results import evaluate, pointer_get, same_json, repeatability

class Comparisons(unittest.TestCase):
    def test_pointer_and_explicit_expectations(self):
        self.assertEqual(pointer_get({'a/b': [3]}, '/a~1b/0'), 3)
        self.assertFalse(same_json({'a': [True]}, {'a': [1]}))
        run = {'repository': 'fixture', 'assessment': 'expectations_match', 'checks': [{'tool': 'x', 'pointer': '/a', 'actual': 1}]}
        self.assertEqual(repeatability([run]) [0]['status'], 'inconclusive')
        self.assertEqual(repeatability([run, run])[0]['status'], 'repeatable')
        changed = {**run, 'checks': [{'tool': 'x', 'pointer': '/a', 'actual': 2}]}
        self.assertEqual(repeatability([run, changed])[0]['status'], 'different')
        path = Path(tempfile.mkdtemp(dir='E:/temp', prefix='cdas-comparison-test-'))
        (path / 'cdas_test.json').write_text(json.dumps({'content': [{'type': 'text', 'text': '{"tests": {"passed": 3}}'}]}), encoding='utf8')
        assertion = {'tool': 'cdas_test', 'pointer': '/tests/passed', 'equals': 3, 'source': 'independent evidence'}
        self.assertEqual(evaluate(path, assertion)['status'], 'match')
        self.assertEqual(evaluate(path, {**assertion, 'equals': 4})['status'], 'mismatch')
        self.assertEqual(evaluate(path, {**assertion, 'source': ''})['status'], 'inconclusive')
        self.assertEqual(evaluate(path, {**assertion, 'pointer': '/absent'})['status'], 'inconclusive')
        self.assertEqual(evaluate(path, {**assertion, 'equals': True})['status'], 'mismatch')
        (path / 'cdas_test.json').write_text(json.dumps({'isError': True, 'content': [{'type': 'text', 'text': '{"status":"EXECUTION_FAILED"}'}]}), encoding='utf8')
        self.assertEqual(evaluate(path, {'tool': 'cdas_test', 'pointer': '/status', 'equals': 'EXECUTION_FAILED', 'source': 'fixture'})['status'], 'match')
        self.assertEqual(evaluate(path, {'tool': 'cdas_test', 'pointer': '/status', 'contains': 'FAILED', 'source': 'fixture'})['status'], 'match')
        (path / 'cdas_test.json').write_text(json.dumps({'content': [{'type': 'text', 'text': json.dumps({'output': '# tests 10\n# pass 0\n# fail 10\n# skipped 0\n'})}]}), encoding='utf8')
        tap = {'tool': 'cdas_test', 'pointer': '/output', 'tap_counts': {'tests': 1, 'pass': 0, 'fail': 1, 'skipped': 0}, 'source': 'reference'}
        self.assertEqual(evaluate(path, tap)['status'], 'mismatch')

if __name__ == '__main__':
    unittest.main()
