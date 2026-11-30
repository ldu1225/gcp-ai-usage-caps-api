"""Guard: the repository must never ship a default that points customers at the author's test environment.

Every customer deploys the API in its own hub project and issues its own keys (scripts/issue_api_key.sh).
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BANNED = re.compile(r"duleetest|dulee-ai-test|484712896449|rockpark-agents")


class NoHardcodedEnvironmentTests(unittest.TestCase):
    def _tracked(self) -> list[Path]:
        try:
            out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
            return [ROOT / p for p in out.splitlines()]
        except (OSError, subprocess.CalledProcessError):
            return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]

    def test_no_author_project_ids_or_urls(self):
        hits = []
        for path in self._tracked():
            if path.suffix in (".png", ".jpg", ".svg", ".mp4", ".pyc") or not path.is_file() or path == Path(__file__):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if BANNED.search(line):
                    hits.append("%s:%d" % (path.relative_to(ROOT), i))
        self.assertEqual(hits, [], "author test environment referenced: %s" % hits[:20])

    def test_key_issuance_script_has_no_default_project(self):
        script = (ROOT / "scripts" / "issue_api_key.sh").read_text(encoding="utf-8")
        self.assertIn('HUB=""', script)
        self.assertIn("--project HUB (the project running YOUR Caps API) is required", script)


if __name__ == "__main__":
    unittest.main()
