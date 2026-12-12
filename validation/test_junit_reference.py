import unittest
from junit_reference import parse_junit

class JunitReference(unittest.TestCase):
    def test_counts_and_rejects_unsafe_or_empty(self):
        xml = b'<testsuite><testcase/><testcase><failure/></testcase><testcase><skipped/></testcase><testcase><error/></testcase></testsuite>'
        self.assertEqual(parse_junit(xml), {'tests': 4, 'passed': 1, 'failed': 1, 'errors': 1, 'skipped': 1})
        with self.assertRaises(ValueError): parse_junit(b'<testsuite tests="3"/>')
        with self.assertRaises(ValueError): parse_junit(b'<!DOCTYPE x><testsuite/>')
        with self.assertRaises(ValueError): parse_junit(b'<testsuite><testcase><failure/><skipped/></testcase></testsuite>')

if __name__ == '__main__':
    unittest.main()
