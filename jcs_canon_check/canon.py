"""Canonicalize JSON and report input findings."""
import json
import math
from typing import List, NamedTuple, Optional, Tuple

MAX_BYTES = 16777216
MAX_DEPTH = 128
MAX_NUMBER_CHARS = 1000

class Finding(NamedTuple):
    severity: str
    code: str
    path: str
    message: str

MESSAGES = {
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

class Object(list):
    pass

class Number(NamedTuple):
    text: str
    integer: bool

class Constant(NamedTuple):
    text: str

def es_number(x: float) -> str:
    if not math.isfinite(x):
        raise ValueError('non-finite number')
    if x == 0:
        return '0'
    sign = '-' if x < 0 else ''
    s = repr(abs(x)).lower()
    mantissa, _, exponent = s.partition('e')
    exp = int(exponent) if exponent else 0
    before, _, after = mantissa.partition('.')
    digits = before + after
    n = len(before) + exp
    while digits.startswith('0'):
        digits = digits[1:]
        n -= 1
    digits = digits.rstrip('0')
    k = len(digits)
    if k <= n <= 21:
        result = digits + '0' * (n - k)
    elif 0 < n <= 21:
        result = digits[:n] + '.' + digits[n:]
    elif -6 < n <= 0:
        result = '0.' + '0' * -n + digits
    else:
        e = n - 1
        result = digits[0] + ('.' + digits[1:] if k > 1 else '') + 'e' + ('+' if e >= 0 else '-') + str(abs(e))
    return sign + result

def pointer(path, key):
    return path + '/' + str(key).replace('~', '~0').replace('/', '~1')

def surrogate(text):
    return any(0xd800 <= ord(c) <= 0xdfff for c in text)

def parse(data):
    findings = []
    def add(code, path='', message=None, severity='error'):
        findings.append(Finding(severity, code, path, message or MESSAGES[code]))
    if len(data) > MAX_BYTES:
        add('too-large')
        return None, findings
    if data.startswith(b'\xef\xbb\xbf'):
        add('utf8-bom')
        return None, findings
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        add('invalid-utf8')
        return None, findings
    depth = 0
    inside = False
    escaped = False
    for c in text:
        if inside:
            if escaped:
                escaped = False
            elif c == '\\':
                escaped = True
            elif c == '"':
                inside = False
        elif c == '"':
            inside = True
        elif c in '[{':
            depth += 1
            if depth > MAX_DEPTH:
                add('too-deep')
                return None, findings
        elif c in ']}':
            depth -= 1
    try:
        value = json.loads(text, object_pairs_hook=Object,
                           parse_int=lambda s: Number(s, True),
                           parse_float=lambda s: Number(s, False),
                           parse_constant=Constant)
    except (ValueError, RecursionError):
        add('invalid-json')
        return None, findings
    def walk(v, path):
        if isinstance(v, Object):
            seen = set()
            for key, child in v:
                p = pointer(path, key)
                if surrogate(key):
                    add('lone-surrogate', p)
                if key in seen:
                    add('duplicate-key', p)
                seen.add(key)
                walk(child, p)
        elif isinstance(v, Number):
            if len(v.text) > MAX_NUMBER_CHARS:
                add('number-too-long', path)
            else:
                x = float(v.text)
                if math.isinf(x):
                    add('number-overflow', path)
                elif v.integer and (len(v.text.lstrip('-')) > 16 or (len(v.text.lstrip('-')) == 16 and v.text.lstrip('-') > '9007199254740991')):
                    add('unsafe-integer', path, 'integer is outside +/-(2^53-1) and may have lost precision; canonical text ' + es_number(x), 'warning')
        elif isinstance(v, Constant):
            add('non-json-number', path)
        elif isinstance(v, str):
            if surrogate(v):
                add('lone-surrogate', path)
        elif isinstance(v, list):
            for i, child in enumerate(v):
                walk(child, pointer(path, i))
    walk(value, '')
    return value, findings

def encode(v):
    if isinstance(v, Object):
        return '{' + ','.join(encode(k) + ':' + encode(x) for k, x in sorted(v, key=lambda pair: pair[0].encode('utf-16-be'))) + '}'
    if isinstance(v, Number):
        return es_number(float(v.text))
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False, separators=(',', ':'))
    if isinstance(v, list):
        return '[' + ','.join(encode(x) for x in v) + ']'
    if v is None:
        return 'null'
    return 'true' if v else 'false'

def canonicalize(data: bytes) -> Tuple[Optional[bytes], List[Finding]]:
    value, findings = parse(data)
    if any(f.severity == 'error' for f in findings):
        return None, findings
    return encode(value).encode('utf-8'), findings

def first_difference(a: bytes, b: bytes) -> Optional[str]:
    av, af = parse(a)
    bv, bf = parse(b)
    if any(f.severity == 'error' for f in af + bf):
        raise ValueError('invalid input')
    def diff(x, y, path):
        if type(x) is not type(y):
            return path
        if isinstance(x, Object):
            xd, yd = dict(x), dict(y)
            for key in sorted(xd.keys() | yd.keys(), key=lambda s: s.encode('utf-16-be')):
                p = pointer(path, key)
                if key not in xd or key not in yd:
                    return p
                hit = diff(xd[key], yd[key], p)
                if hit is not None:
                    return hit
            return None
        if isinstance(x, Number):
            return None if es_number(float(x.text)) == es_number(float(y.text)) else path
        if isinstance(x, list):
            for i, (left, right) in enumerate(zip(x, y)):
                hit = diff(left, right, pointer(path, i))
                if hit is not None:
                    return hit
            return pointer(path, min(len(x), len(y))) if len(x) != len(y) else None
        return None if x == y else path
    return diff(av, bv, '')
