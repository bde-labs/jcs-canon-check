"""Command line interface."""
import argparse
import hashlib
import json
import re
import sys
from typing import BinaryIO, List, Optional, TextIO
from .canon import MAX_BYTES, Finding, canonicalize, first_difference

class UsageError(Exception):
    pass

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)

def format_finding(finding: Finding, file: str) -> str:
    return '{}: {} at {} in {}: {}\n'.format(finding.severity, finding.code, json.dumps(finding.path, ensure_ascii=True), json.dumps(file, ensure_ascii=True), finding.message)

def main(argv: Optional[List[str]] = None, stdout: Optional[BinaryIO] = None, stderr: Optional[TextIO] = None) -> int:
    if stdout is None:
        stdout = sys.stdout.buffer
    if stderr is None:
        stderr = sys.stderr
    parser = Parser(prog='jcs-canon-check')
    subs = parser.add_subparsers(dest='command', required=True)
    canon = subs.add_parser('canon')
    canon.add_argument('file')
    group = canon.add_mutually_exclusive_group()
    group.add_argument('--out-hash', action='store_true')
    group.add_argument('--json', action='store_true')
    equal = subs.add_parser('equal')
    equal.add_argument('a')
    equal.add_argument('b')
    equal.add_argument('--json', action='store_true')
    verify = subs.add_parser('verify')
    verify.add_argument('file')
    verify.add_argument('--sha256', required=True)
    verify.add_argument('--json', action='store_true')
    try:
        args = parser.parse_args(argv)
        if args.command == 'verify' and not re.fullmatch('[0-9a-fA-F]{64}', args.sha256):
            raise UsageError('invalid SHA-256')
    except UsageError:
        stderr.write('error: usage: invalid arguments\n')
        return 2
    files = [args.a, args.b] if args.command == 'equal' else [args.file]
    data = []
    for file in files:
        try:
            with open(file, 'rb') as stream:
                data.append(stream.read(MAX_BYTES + 1))
        except OSError:
            stderr.write('error: unreadable: ' + json.dumps(file, ensure_ascii=True) + '\n')
            return 2
    results = [canonicalize(item) for item in data]
    findings = [(file, finding) for file, (_, fs) in zip(files, results) for finding in fs]
    ok = all(result is not None for result, _ in results)
    records = [dict(file=file, **finding._asdict()) for file, finding in findings]
    if not args.json:
        for file, finding in findings:
            stderr.write(format_finding(finding, file))
    code = 0 if ok else 1
    obj = dict(command=args.command, findings=records, ok=ok)
    if args.command == 'canon':
        result = results[0][0]
        digest = hashlib.sha256(result).hexdigest() if ok else None
        obj.update(file=args.file, canonical=result.decode('utf-8') if ok else None, sha256=digest)
        if ok and not args.json:
            stdout.write((digest + '\n').encode() if args.out_hash else result)
    elif args.command == 'equal':
        path = first_difference(*data) if ok else None
        same = path is None if ok else None
        obj.update(files=files, equal=same, path=path)
        if ok:
            code = 0 if same else 1
            if not args.json:
                stdout.write(('equal\n' if same else 'differ at ' + json.dumps(path, ensure_ascii=True) + '\n').encode())
    else:
        actual = hashlib.sha256(results[0][0]).hexdigest() if ok else None
        expected = args.sha256.lower()
        match = actual == expected if ok else None
        obj.update(file=args.file, expected=expected, actual=actual, match=match)
        if ok:
            code = 0 if match else 1
            if not args.json:
                stdout.write(('match\n' if match else 'mismatch: expected ' + expected + ' actual ' + actual + '\n').encode())
    if args.json:
        stdout.write((json.dumps(obj, sort_keys=True, ensure_ascii=True) + '\n').encode())
    return code

if __name__ == '__main__':
    sys.exit(main())
