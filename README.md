# jcs-canon-check

Signed JSON verifies only when every party produces the same bytes.

[![Checks](https://github.com/bde-labs/jcs-canon-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/jcs-canon-check/actions/workflows/checks.yml) ![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-green) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/jcs-canon-check jcs-canon-check canon samples/agent-card.json
pipx install git+https://github.com/bde-labs/jcs-canon-check
python3 -B -m jcs_canon_check canon samples/agent-card.json
```

```text
{"capabilities":{"pushNotifications":false,"streaming":true},"defaultInputModes":["text/plain"],"description":"Tab\there, quote \" and slash /","limits":{"maxTokens":4096,"temperature":0.7,"timeoutSeconds":30},"name":"Weather Helper","skills":[{"id":"forecast","name":"Forecast","tags":["weather","rain"]}],"url":"https://agent.example/a2a","version":"1.0.0"}
```

```sh
python3 -B -m jcs_canon_check canon samples/agent-card.json --out-hash
```
```text
be70eff7717b1e55e94d92b77b12c6606bd2c8083a8c69d0c79a63eb36fc2572
```

```sh
python3 -B -m jcs_canon_check equal samples/agent-card.json samples/agent-card-changed.json
```
```text
differ at "/limits/temperature"
```

```sh
python3 -B -m jcs_canon_check canon samples/bad-ijson.json
```
```text
error: duplicate-key at "/a" in "samples/bad-ijson.json": duplicate property name
error: lone-surrogate at "/note" in "samples/bad-ijson.json": string has a lone surrogate
error: number-overflow at "/big" in "samples/bad-ijson.json": number does not fit an IEEE 754 double
error: non-json-number at "/ratio" in "samples/bad-ijson.json": NaN and Infinity are not JSON numbers
warning: unsafe-integer at "/count" in "samples/bad-ijson.json": integer is outside +/-(2^53-1) and may have lost precision; canonical text 18446744073709552000
```

## What it checks

Objects use UTF-16 key order, numbers use ECMAScript number text, and strings use JSON escapes without Unicode normalization.

- `too-large`: input exceeds the byte limit.
- `utf8-bom`: input starts with a UTF-8 byte order mark.
- `invalid-utf8`: input is not UTF-8.
- `too-deep`: nesting exceeds the depth limit.
- `invalid-json`: input is not valid JSON.
- `number-too-long`: a number exceeds the length limit.
- `non-json-number`: NaN or Infinity appears.
- `number-overflow`: a number exceeds double range.
- `duplicate-key`: an object repeats a name.
- `lone-surrogate`: a string contains a lone surrogate.
- `unsafe-integer`: an integer may lose precision in a double.

Exit code 0 means success, 1 means invalid input, a difference or mismatch, and 2 means usage or read failure. Use `--json` for structured results.

## Scope and non-goals

This tool does not sign or verify JWS, validate JSON Schema or A2A rules, support other canonical forms, or read stdin. Underflow such as `1e-400` becomes `0`. The integer warning applies only to integer-syntax numbers.

## Contributing

Report bugs at https://github.com/bde-labs/jcs-canon-check/issues. Ask questions and share ideas at https://github.com/bde-labs/jcs-canon-check/discussions.

Issues, fixtures and pull requests are welcome. Run `bash check`.

Apache-2.0 json-canonicalization test vectors are vendored under `tests/upstream/`.
