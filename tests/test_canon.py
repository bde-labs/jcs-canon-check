import json
import math
import random
import re
import struct
import unittest
from pathlib import Path
from jcs_canon_check.canon import canonicalize, es_number, first_difference, MESSAGES

REFUSAL = [
    (b'', None, [('error', 'invalid-json', '')]),
    (b' ', None, [('error', 'invalid-json', '')]),
    (b'{"a":}', None, [('error', 'invalid-json', '')]),
    (b'[1,]', None, [('error', 'invalid-json', '')]),
    (b'"\x01"', None, [('error', 'invalid-json', '')]),
    (b"{'a':1}", None, [('error', 'invalid-json', '')]),
    (b'1 2', None, [('error', 'invalid-json', '')]),
    (b'01', None, [('error', 'invalid-json', '')]),
    (b'\xef\xbb\xbf{}', None, [('error', 'utf8-bom', '')]),
    (b'"\xff"', None, [('error', 'invalid-utf8', '')]),
    (b'"\xed\xa0\x80"', None, [('error', 'invalid-utf8', '')]),
    (b'NaN', None, [('error', 'non-json-number', '')]),
    (b'Infinity', None, [('error', 'non-json-number', '')]),
    (b'-Infinity', None, [('error', 'non-json-number', '')]),
    (b'[1e400]', None, [('error', 'number-overflow', '/0')]),
    (b'-1e400', None, [('error', 'number-overflow', '')]),
    # (b'1' + b'0' * 400) -> None, [('error', 'number-overflow', '')]  (build in code)
    (b'{"\\udc00": 1}', None, [('error', 'lone-surrogate', '/\udc00')]),
    (b'["ok", "\\ud800"]', None, [('error', 'lone-surrogate', '/1')]),
    (b'"\\udc00\\ud800"', None, [('error', 'lone-surrogate', '')]),
    (b'{"a/b": {"m~n": [1, {"x": NaN}]}}', None, [('error', 'non-json-number', '/a~1b/m~0n/1/x')]),
    (b'{"a": 1, "a": 2, "a": 3}', None, [('error', 'duplicate-key', '/a'), ('error', 'duplicate-key', '/a')]),
    (b'{"\\ud800x": 1, "\\ud800x": 2}', None, [('error', 'lone-surrogate', '/\ud800x'), ('error', 'lone-surrogate', '/\ud800x'), ('error', 'duplicate-key', '/\ud800x')]),
    (b'{"a": 1, "\\u0061": 2}', None, [('error', 'duplicate-key', '/a')]),
]
BOUNDARY = [
    # build in code: b'[' * 128 + b']' * 128 -> same bytes, []
    # build in code: b'[' * 129 + b']' * 129 -> None, [('error', 'too-deep', '')]
    # build in code: b'0.' + b'1' * 998 (1000 chars) -> b'0.1111111111111111', []
    # build in code: b'0.' + b'1' * 999 (1001 chars) -> None, [('error', 'number-too-long', '')]
    # build in code: b' ' * 16777217 -> None, [('error', 'too-large', '')]
    # build in code: b'0' + b' ' * 16777215 (exactly 16777216 bytes) -> b'0', []
    (b'9007199254740991', b'9007199254740991', []),
    (b'9007199254740992', b'9007199254740992', [('warning', 'unsafe-integer', '')]),
    (b'-9007199254740991', b'-9007199254740991', []),
    (b'-9007199254740992', b'-9007199254740992', [('warning', 'unsafe-integer', '')]),
    (b'9007199254740993.0', b'9007199254740992', []),
    (b'1e300', b'1e+300', []),
    (b'1e-400', b'0', []),
    (b'-1e-400', b'0', []),
    (b'-0', b'0', []),
    (b'-0.0', b'0', []),
    (b'5', b'5', []),
    (b'"top"', b'"top"', []),
    (b'null', b'null', []),
    (b' \t\r\n[ 1 , "x" ] \n', b'[1,"x"]', []),
    (b'[1E2, 1.5e-7, -0.000001, 123456789012345678901234]', b'[100,1.5e-7,-0.000001,1.2345678901234569e+23]', [('warning', 'unsafe-integer', '/3')]),
]
STRINGS = [
    (b'"\\u2028\\u007f\x5cu0080\x5cu001f\\b\\t\\n\\f\\r\\/\\"\\\\"', b'"\xe2\x80\xa8\x7f\xc2\x80\x5cu001f\\b\\t\\n\\f\\r/\\"\\\\"', []),
    (b'"\x5cu0000\x5cu000b\x5cu001F"', b'"\x5cu0000\x5cu000b\x5cu001f"', []),
    (b'"A\\u030a"', b'"A\xcc\x8a"', []),
    (b'"\\u00e9"', b'"\xc3\xa9"', []),
    (b'"\\ud83d\\ude00"', b'"\xf0\x9f\x98\x80"', []),
    (b'"\\uD83D\\uDE00"', b'"\xf0\x9f\x98\x80"', []),
    (b'{"b": [], "a": {}, "": 0}', b'{"":0,"a":{},"b":[]}', []),
    (b'{"\\ufb33": 1, "\\ud83d\\ude00": 2}', b'{"\xf0\x9f\x98\x80":2,"\xef\xac\xb3":1}', []),
]
DIFFS = [
    (b'{}', b'[]', ''),
    (b'[1,2]', b'[1,2,3]', '/2'),
    (b'[1,2,3]', b'[1,2]', '/2'),
    (b'{"a":1}', b'{"a":1,"b":2}', '/b'),
    (b'{"b":1,"a":2}', b'{"a":3,"b":0}', '/a'),
    (b'1.0', b'1', None),
    (b'"\\u00e9"', b'"e\\u0301"', ''),
    (b'{"x":[0,{"a/b":true}]}', b'{"x":[0,{"a/b":false}]}', '/x/1/a~1b'),
    (b'{"\\ud83d\\ude00":1,"\\ufb33":1}', b'{"\\ud83d\\ude00":2,"\\ufb33":2}', '/\U0001f600'),
    (b'null', b'false', ''),
    (b'[1e2]', b'[100]', None),
]

class CanonTests(unittest.TestCase):
    def check_rows(self, rows):
        for data, expected, findings in rows:
            with self.subTest(data=data[:80]):
                result, found = canonicalize(data)
                self.assertEqual(result, expected)
                self.assertEqual([(f.severity, f.code, f.path) for f in found], findings)

    def test_rfc_sample_hex(self):
        root = Path(__file__).resolve().parent
        raw = bytes.fromhex((root / 'upstream/inhex/values.txt').read_text())
        expected = bytes.fromhex('7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d')
        self.assertEqual(canonicalize(raw), (expected, []))

    def test_rfc_sort_order(self):
        data = b'{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", "\\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One", "\\ud83d\\ude00": "Emoji: Grinning Face", "\xc2\x80": "Control", "\\u00f6": "Latin Small Letter O With Diaeresis"}'
        output, findings = canonicalize(data)
        self.assertEqual(findings, [])
        result = json.loads(output)
        self.assertEqual(list(result.values()), [
            'Carriage Return', 'One', 'Control',
            'Latin Small Letter O With Diaeresis', 'Euro Sign',
            'Emoji: Grinning Face', 'Hebrew Letter Dalet With Dagesh',
        ])
        keys = list(result)
        self.assertNotEqual(keys, sorted(keys))

    def test_appendix_b_numbers(self):
        rows = APPENDIX.splitlines()
        for row in rows:
            h, expected = row.split()
            x = struct.unpack('>d', bytes.fromhex(h))[0]
            if expected == 'error':
                with self.assertRaises(ValueError): es_number(x)
            else: self.assertEqual(es_number(x), expected)

    def test_number_roundtrip_property(self):
        rng = random.Random(8785)
        for _ in range(20000):
            x = struct.unpack('>d', rng.getrandbits(64).to_bytes(8, 'big'))[0]
            if math.isfinite(x):
                text = es_number(x)
                self.assertEqual(float(text), x)
                self.assertRegex(text, r'^-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?(e[+-][1-9][0-9]*)?$')

    def test_string_table(self): self.check_rows(STRINGS)
    def test_refusal_table(self):
        self.check_rows(REFUSAL + [(b'1' + b'0' * 400, None, [('error', 'number-overflow', '')])])
    def test_boundary_table(self):
        self.check_rows(BOUNDARY + [(b'['*128+b']'*128, b'['*128+b']'*128, []), (b'['*129+b']'*129, None, [('error','too-deep','')]), (b'0.'+b'1'*998, b'0.1111111111111111', []), (b'0.'+b'1'*999, None, [('error','number-too-long','')]), (b' '*16777217, None, [('error','too-large','')]), (b'0'+b' '*16777215, b'0', [])])
    def test_finding_messages(self):
        inputs = {
            'too-large': b' ' * 16777217, 'utf8-bom': b'\xef\xbb\xbf',
            'invalid-utf8': b'\xff', 'too-deep': b'[' * 129,
            'invalid-json': b'', 'number-too-long': b'0.' + b'1' * 999,
            'non-json-number': b'NaN', 'number-overflow': b'1e400',
            'duplicate-key': b'{"a":1,"a":2}', 'lone-surrogate': b'"\\ud800"',
        }
        expected = {
            'too-large': 'input is larger than 16777216 bytes',
            'utf8-bom': 'input starts with a UTF-8 byte order mark',
            'invalid-utf8': 'input is not valid UTF-8',
            'too-deep': 'nesting is deeper than 128 levels',
            'invalid-json': 'input is not valid JSON',
            'number-too-long': 'number token is longer than 1000 characters',
            'non-json-number': 'NaN and Infinity are not JSON numbers',
            'number-overflow': 'number does not fit an IEEE 754 double',
            'duplicate-key': 'duplicate property name',
            'lone-surrogate': 'string has a lone surrogate',
        }
        for code, data in inputs.items():
            self.assertEqual(canonicalize(data)[1][0].message, expected[code])
        self.assertEqual(canonicalize(b'9007199254740993')[1][0].message, 'integer is outside +/-(2^53-1) and may have lost precision; canonical text 9007199254740992')
    def test_first_difference_table(self):
        for a, b, expected in DIFFS: self.assertEqual(first_difference(a,b), expected)
        with self.assertRaises(ValueError): first_difference(b'NaN', b'1')
    def test_fuzz_properties(self):
        rng = random.Random(2450)
        parts = ['{','}','[',']',',',':','"a"','"\\u0061"','"\\ud800"','"\\ud83d\\ude00"','"\\u00e9"','"x"','1','-0','0.1','1e400','9007199254740993','NaN','true','null',' ']
        accepted = 0
        for _ in range(5000):
            data = ''.join(rng.choice(parts) for _ in range(rng.randint(0,12))).encode('ascii')
            result, findings = canonicalize(data)
            for f in findings:
                self.assertIn(f.code, set(MESSAGES) | {'unsafe-integer'})
                self.assertTrue(not f.path or f.path.startswith('/'))
            if result is not None:
                accepted += 1
                result.decode('utf-8')
                again, fs = canonicalize(result)
                self.assertEqual(again, result)
                self.assertTrue(all(f.severity == 'warning' for f in fs))
        self.assertEqual(accepted, 251)

APPENDIX = """0000000000000000 0
8000000000000000 0
0000000000000001 5e-324
8000000000000001 -5e-324
7fefffffffffffff 1.7976931348623157e+308
ffefffffffffffff -1.7976931348623157e+308
4340000000000000 9007199254740992
c340000000000000 -9007199254740992
4430000000000000 295147905179352830000
44b52d02c7e14af5 9.999999999999997e+22
44b52d02c7e14af6 1e+23
44b52d02c7e14af7 1.0000000000000001e+23
444b1ae4d6e2ef4e 999999999999999700000
444b1ae4d6e2ef4f 999999999999999900000
444b1ae4d6e2ef50 1e+21
3eb0c6f7a0b5ed8c 9.999999999999997e-7
3eb0c6f7a0b5ed8d 0.000001
41b3de4355555553 333333333.3333332
41b3de4355555554 333333333.33333325
41b3de4355555555 333333333.3333333
41b3de4355555556 333333333.3333334
41b3de4355555557 333333333.33333343
becbf647612f3696 -0.0000033333333333333333
43143ff3c1cb0959 1424953923781206.2
7fffffffffffffff error
7ff0000000000000 error"""
