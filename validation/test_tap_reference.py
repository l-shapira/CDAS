import unittest
from tap_reference import parse_summary

class TapReference(unittest.TestCase):
    def test_summary_requires_observed_tests_and_unique_counts(self):
        text = 'TAP version 13\n1..1\n# tests 1\n# pass 0\n# fail 1\n# skipped 0\n'
        self.assertEqual(parse_summary(text), {'tests': 1, 'pass': 0, 'fail': 1, 'skipped': 0})
        with self.assertRaises(ValueError):
            parse_summary(text.replace('# tests 1', '# tests 0'))
        with self.assertRaises(ValueError):
            parse_summary(text + '# fail 1\n')
        with self.assertRaises(ValueError):
            parse_summary(text.replace('# pass 0\n', ''))

if __name__ == '__main__':
    unittest.main()
