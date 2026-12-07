import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The public checkout adds these publisher files. Other license* names stay forbidden.
PUBLISHER_LICENSE_NAMES = {"license", "license.md"}


def extra_license_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in PUBLISHER_LICENSE_NAMES:
        return False
    return lowered.startswith("license")

class PackagingTests(unittest.TestCase):
    def test_pyproject_fields(self):
        text = (ROOT / 'pyproject.toml').read_text()
        for item in ['setuptools>=77', 'setuptools.build_meta', 'jcs-canon-check', '0.1.0', 'Offline RFC 8785 JSON canonicalizer: exact signing bytes, SHA-256, and I-JSON input checks.', 'README.md', '>=3.9', 'MIT', 'dependencies = []', '"json", "canonicalization", "rfc8785", "jcs", "i-json", "signing", "cli"', 'jcs_canon_check.cli:main', 'https://github.com/bde-labs/jcs-canon-check', 'https://github.com/bde-labs/jcs-canon-check/issues', 'packages = ["jcs_canon_check"]']:
            self.assertIn(item, text)
        description = re.search(r'^description = "([^"]*)"$', text, re.MULTILINE)
        self.assertIsNotNone(description)
        self.assertLess(len(description.group(1)), 140)
    def test_readme_and_export_hygiene(self):
        readme = (ROOT / 'README.md').read_text()
        self.assertTrue(readme.startswith('# jcs-canon-check'))
        self.assertIn('https://github.com/bde-labs/jcs-canon-check/actions/workflows/checks.yml/badge.svg', readme)
        for command in ['uvx --from git+https://github.com/bde-labs/jcs-canon-check jcs-canon-check canon samples/agent-card.json', 'pipx install git+https://github.com/bde-labs/jcs-canon-check', 'python3 -B -m jcs_canon_check canon samples/agent-card.json']:
            self.assertIn(command, readme)
        expected = r'{"capabilities":{"pushNotifications":false,"streaming":true},"defaultInputModes":["text/plain"],"description":"Tab\there, quote \" and slash /","limits":{"maxTokens":4096,"temperature":0.7,"timeoutSeconds":30},"name":"Weather Helper","skills":[{"id":"forecast","name":"Forecast","tags":["weather","rain"]}],"url":"https://agent.example/a2a","version":"1.0.0"}'
        self.assertIn(expected, readme.splitlines())
        for path in ROOT.rglob('*'):
            if '.git' in path.relative_to(ROOT).parts:
                continue
            if path.is_file():
                data = path.read_bytes()
                self.assertTrue(all(c == 10 or 32 <= c <= 126 for c in data), str(path))
                text = data.decode('ascii')
                self.assertIsNone(re.search(r'(?<![A-Za-z0-9_])#[0-9]', text))
                self.assertIsNone(re.search(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', text))
                self.assertIsNone(re.search(r'\bMike\b', text))
                self.assertIsNone(re.search(r'''(?i)\b(?:api[_-]?key|secret|password|token|passwd|credential)\b\s*[:=]\s*['"][^'"]{8,}['"]''', text))
        self.assertFalse(any(extra_license_name(p.name) for p in ROOT.iterdir()))

    def test_publisher_license_names(self):
        self.assertFalse(extra_license_name("LICENSE"))
        self.assertFalse(extra_license_name("LICENSE.md"))
        self.assertTrue(extra_license_name("license.txt"))
        self.assertTrue(extra_license_name("LICENSE.rst"))
