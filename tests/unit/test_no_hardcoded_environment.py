"""Guard: the repository must never ship a default that points customers at a specific (vendor or author) deployment.

Every customer deploys the API in its own hub project and issues its own keys (scripts/issue_api_key.sh). The checks
are generic so this file itself never names a real project.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# A Cloud Run URL that embeds a real-looking project number (placeholders such as 111111111111 / 123456789012 are fine).
RUN_URL = re.compile(r"https://[a-z0-9-]+-(\d{12})\.[a-z0-9-]+\.run\.app")
PLACEHOLDER_NUMBERS = {"111111111111", "123456789012", "000000000000", "999999999999"}
# A shell default that bakes in a concrete project, e.g. PROJECT_ID="${PROJECT_ID:-some-project}".
SHELL_DEFAULT = re.compile(r'\b(PROJECT_ID|HUB|HUB_PROJECT)="\$\{[A-Z_]+:-[a-z][a-z0-9-]{4,29}\}"')
# argparse default with a literal project: default=os.environ.get("PROJECT_ID", "some-project").
PY_DEFAULT = re.compile(r'environ\.get\("PROJECT_ID",\s*"[a-z][a-z0-9-]{4,29}"\)')
# Vendor/demo corporate domains & internal emails that must never appear in a public repository.
PRIVATE_DOMAIN = re.compile(
    r"(?:\b(?:[a-z0-9-]+\.)*altostrat\.com\b|\b[a-z0-9._%+-]+@google\.com\b|\bge-user-cap-pilot\b)",
    re.IGNORECASE,
)


def _tracked() -> list[Path]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        return [ROOT / p for p in out.splitlines()]
    except (OSError, subprocess.CalledProcessError):
        return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]


class NoHardcodedEnvironmentTests(unittest.TestCase):
    def test_no_concrete_deployment_urls_or_project_defaults(self):
        hits = []
        for path in _tracked():
            if path.suffix in (".png", ".jpg", ".svg", ".mp4", ".pyc") or not path.is_file() or path.name == Path(__file__).name:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                m = RUN_URL.search(line)
                if (m and m.group(1) not in PLACEHOLDER_NUMBERS) or SHELL_DEFAULT.search(line) or PY_DEFAULT.search(line):
                    hits.append("%s:%d" % (path.relative_to(ROOT), i))
        self.assertEqual(hits, [], "concrete deployment referenced: %s" % hits[:20])

    def test_key_issuance_script_has_no_default_project(self):
        script = (ROOT / "scripts" / "issue_api_key.sh").read_text(encoding="utf-8")
        self.assertIn('HUB=""', script)
        self.assertIn("--project HUB (the project running YOUR Caps API) is required", script)

    def test_no_private_demo_emails(self):
        hits = []
        for path in _tracked():
            if path.suffix in (".png", ".jpg", ".svg", ".mp4", ".pyc") or not path.is_file() or path.name == Path(__file__).name:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if PRIVATE_DOMAIN.search(line):
                    hits.append("%s:%d" % (path.relative_to(ROOT), i))
        self.assertEqual(hits, [], "private demo email referenced: %s" % hits[:20])


if __name__ == "__main__":
    unittest.main()
