#!/usr/bin/env python3
"""Prepublish scan: release gate keeping secrets, PII, and deployment identifiers out of the repository.

Run before every push or release:

    python3 scripts/prepublish_scan.py                 # files Git would publish from this checkout
    python3 scripts/prepublish_scan.py --root DIR      # every file under DIR

Fails (exit code 1) when a scanned file contains:
  - secret patterns: Caps API keys (gcpai_), webhook HMAC secrets (whsec_), ACP initial passwords
    (acp-init-), raw JWT bearer tokens (Bearer eyJ...), Anthropic/OpenAI project keys (sk-ant-/sk-proj-),
    Google API keys (AIza...), private keys, service account keys, OAuth client secrets, access/refresh
    tokens, GitHub tokens, Slack tokens/webhooks, Google Chat webhook keys;
  - values from git-ignored local config files (deploy.env, config.local.yaml, terraform/terraform.tfvars);
  - terms listed in .prepublish-terms or PREPUBLISH_TERMS (comma-separated);
  - non-example e-mail addresses (outside reserved example/placeholder and Google service-agent domains);
  - Cloud Run URLs with real project numbers or local home directory paths.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SELF = pathlib.Path(__file__).resolve()
TERMS_FILE = ".prepublish-terms"
LOCAL_CONFIG_FILES = ("deploy.env", "config.local.yaml", "terraform/terraform.tfvars")
LOCAL_DEPLOY_ENV_RE = re.compile(r"^deploy\..*\.env$")
MAX_BYTES = 2_000_000

# Explicit non-secret placeholder suffixes (after "gcpai_") used in docs/Dockerfile/tests.
_PLACEHOLDER_GCPAI_SUFFIXES = frozenset({
    "bootstrap_change_me",
    "xxxxxxxxxxxx_yyyyyyyy",
    "xxxxxxxxxxxx_yyyy",
})

_TEST_GCPAI_SUFFIXES = _PLACEHOLDER_GCPAI_SUFFIXES | frozenset({
    "boot_secret_1234567890",
    "boot_1234567890",
    "boot_admin_secret_test_token_0123456789",
    "000000000000_",
    "000000000000_invalid_secret_value_00000",
    "deadbeefcafe_wrong_secret_value_123456",
    "aabbccddeeff_secret123",
    "aabbccddeeff_secret",
    "abc123_secret0123456789012345",
    "abcdef1234567890",
    "e2e_secret",
})

SECRETS = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
    (r"\"private_key\"\s*:\s*\"-----", "service account key"),
    (r"AIza[0-9A-Za-z_\-]{35}", "Google API key"),
    (r"GOCSPX-[0-9A-Za-z_\-]{20,}", "OAuth client secret"),
    (r"ya29\.[0-9A-Za-z_\-]{20,}", "Google access token"),
    (r"1//0[0-9A-Za-z_\-]{30,}", "Google refresh token"),
    (r"gh[pousr]_[A-Za-z0-9]{36,}", "GitHub token"),
    (r"github_pat_[A-Za-z0-9_]{40,}", "GitHub token"),
    (r"https://[^/\s:@]+:[^/\s@]{8,}@github\.com", "credential in a Git URL"),
    (r"xox[baprs]-[0-9A-Za-z\-]{10,}", "Slack token"),
    (r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{12,}", "Slack webhook"),
    (r"chat\.googleapis\.com/v1/spaces/[A-Za-z0-9_\-]+/messages\?key=[A-Za-z0-9_\-]{20,}", "Chat webhook key"),
    (r"gcpai_[A-Za-z0-9_\-]{12,}", "Caps API key"),
    (r"whsec_[A-Za-z0-9_\-]{32,}", "webhook signing secret"),
    (r"acp-init-[A-Za-z0-9_\-]{10,}", "ACP initial admin password"),
    (r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", "raw JWT bearer token"),
    (r"sk-(?:ant|proj)-[A-Za-z0-9_\-]{20,}", "third-party AI API key"),
]

EMAIL_RE = re.compile(r"(?<![A-Za-z0-9:/])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
OK_EMAIL_DOMAINS = (
    "example.com",
    "example.net",
    "example.org",
    "company.com",
    "corp.com",
    "test.com",
    "localhost",
    "iam.gserviceaccount.com",
    "developer.gserviceaccount.com",
    "gserviceaccount.com",
    "users.noreply.github.com",
)
_TEST_ONLY_EMAIL_DOMAINS = (
    "co.com",
    "b.com",
    "x.com",
    "evil.com",
    "businessaicode.googleapis.com",
)
RUN_APP_RE = re.compile(r"https://[a-z0-9-]+-\d{6,}\.[a-z0-9-]+\.run\.app")
# Synthetic placeholder project numbers used in docs/tests (e.g. 111111111111, 123456789012, 999999999999).
_SYNTHETIC_RUN_NUM_RE = re.compile(r"-(?:123456\d*|0{6,}|1{6,}|2{6,}|9{6,})\.")
HOME_RE = re.compile(r"/Users/[A-Za-z][\w.-]*/|/home/[a-z][\w.-]*/|C:\\Users\\[A-Za-z]")
TWELVE_DIGITS_RE = re.compile(r"(?<![\w-])\d{12}(?![\w-])")

GENERIC = {
    "true", "false", "none", "null", "global", "us", "eu", "en", "ko", "utc", "asia/seoul", "us-central1",
    "ge_analytics", "google", "google_oauth", "iap", "local", "auto", "allauthenticatedusers",
    "your organization", "billing_export", "billing_detailed_usage", "1gi", "512mi", "2gi", "manual",
    "iam_allow_swap", "iam_deny", "notify_only", "telemetry_routed",
}
REGION_RE = re.compile(r"[a-z]+-[a-z]+\d{1,2}")


def mask(value) -> str:
    text = str(value)
    return (text[:2] + "***") if len(text) > 2 else "***"


def read_terms() -> tuple[set[str], set[str]]:
    """Returns (terms, allowed) from .prepublish-terms and PREPUBLISH_TERMS / PREPUBLISH_ALLOW."""
    terms: set[str] = set()
    allowed: set[str] = set()
    path = ROOT / TERMS_FILE
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line.startswith("!"):
                if line[1:].strip():
                    allowed.add(line[1:].strip())
            elif line:
                terms.add(line)
    for term in (os.environ.get("PREPUBLISH_TERMS") or "").split(","):
        if term.strip():
            terms.add(term.strip().lower())
    for phrase in (os.environ.get("PREPUBLISH_ALLOW") or "").split(","):
        if phrase.strip():
            allowed.add(phrase.strip().lower())
    return terms, allowed


def _scalar_values(text: str) -> list[str]:
    values = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^[\w.\-\"]+\s*(?:=|:)\s*(.+)$", line)
        if not match:
            if line.startswith("- "):
                values.append(line[2:])
            continue
        raw = match.group(1).split(" #", 1)[0].strip()
        raw = raw.strip("[]")
        for part in raw.split(","):
            values.append(part)
    out = []
    for value in values:
        value = value.strip().strip("'\"").strip()
        for prefix in ("serviceAccount:", "user:", "group:", "domain:"):
            if value.startswith(prefix):
                value = value[len(prefix):]
        if value:
            out.append(value)
    return out


def _is_identifier(low: str) -> bool:
    if len(low) < 6 or low in GENERIC:
        return False
    if re.search(r"\s|\*", low) or low.startswith(("gemini-", "your-", "roles/", "http://localhost",
                                                    "gcp-ai-usage-caps-api")):
        return False
    if re.search(r"example\.(?:com|net|org)", low):
        return False
    if REGION_RE.fullmatch(low):
        return False
    if low.isdigit():
        return len(low) >= 9
    if re.fullmatch(r"[a-z]+", low) and len(low) < 10:
        return False
    return True


def is_local_config_name(name: str) -> bool:
    if name in (TERMS_FILE,) + tuple(pathlib.Path(f).name for f in LOCAL_CONFIG_FILES):
        return True
    if name.endswith(".example") or name.endswith(".example.env"):
        return False
    return bool(LOCAL_DEPLOY_ENV_RE.fullmatch(name))


def local_values() -> set[str]:
    found: set[str] = set()
    paths = [ROOT / rel for rel in LOCAL_CONFIG_FILES]
    paths += [p for p in sorted(ROOT.glob("deploy.*.env")) if is_local_config_name(p.name)]
    for path in paths:
        if not path.is_file():
            continue
        for value in _scalar_values(path.read_text(encoding="utf-8", errors="replace")):
            low = value.lower().rstrip("/")
            if _is_identifier(low):
                found.add(low)
    return found


def publish_set(args):
    if args.root:
        base = pathlib.Path(args.root).resolve()
        files = [p for p in base.rglob("*") if p.is_file() and ".git" not in p.relative_to(base).parts]
        return base, files
    if args.files:
        base = ROOT
        names = pathlib.Path(args.files).read_text(encoding="utf-8").splitlines()
        return base, [base / n.strip() for n in names if n.strip()]
    try:
        out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        print("note: no Git checkout at %s; scanning every file (as with --root)" % ROOT.name)
        return ROOT, [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.relative_to(ROOT).parts]
    return ROOT, [ROOT / n for n in out.splitlines() if n and (ROOT / n).is_file()]


def check_text(rel: str, text: str, terms=(), values=(), allowed=()) -> tuple[list[str], list[str]]:
    """Returns (problems, notes) for one file."""
    problems: list[str] = []
    notes: list[str] = []
    norm_rel = rel.replace("\\", "/")
    low = text.lower()
    named = low
    for phrase in allowed:
        named = named.replace(phrase, " ")
    in_tests = norm_rel.startswith("tests/")
    for pattern, label in SECRETS:
        if label == "Caps API key":
            allow_set = _TEST_GCPAI_SUFFIXES if in_tests else _PLACEHOLDER_GCPAI_SUFFIXES
            matches = [m.group(0)[6:] for m in re.finditer(pattern, text)]
            if any(suffix not in allow_set for suffix in matches):
                problems.append("%s: %s" % (rel, label))
        elif re.search(pattern, text):
            problems.append("%s: %s" % (rel, label))
    for term in terms:
        if re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", named):
            problems.append("%s: listed term %s" % (rel, mask(term)))
    for value in values:
        if value in named:
            problems.append("%s: value from local configuration %s" % (rel, mask(value)))
    for match in EMAIL_RE.finditer(text):
        email = match.group(0).lower().rstrip(".")
        domain = email.split("@", 1)[1]
        if domain == "example" or domain.endswith(".example"):
            continue
        if domain.startswith(("example.com", "example.net", "example.org")):
            continue
        if in_tests and (domain.startswith("company.com")
                         or any(domain == d or domain.endswith("." + d) for d in _TEST_ONLY_EMAIL_DOMAINS)):
            continue
        if not any(domain == d or domain.endswith("." + d) for d in OK_EMAIL_DOMAINS):
            problems.append("%s: e-mail address %s" % (rel, mask(email)))
    for match in RUN_APP_RE.finditer(text):
        url = match.group(0)
        if in_tests and _SYNTHETIC_RUN_NUM_RE.search(url):
            continue
        problems.append("%s: Cloud Run URL with a project number %s" % (rel, mask(url[8:])))
    if HOME_RE.search(text):
        problems.append("%s: local home directory path" % rel)
    for match in TWELVE_DIGITS_RE.finditer(text):
        notes.append("%s: 12-digit number %s" % (rel, mask(match.group(0))))
    return problems, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--root", help="scan every file under this directory instead of the Git publish set")
    group.add_argument("--files", help="scan the files listed in this file (paths relative to the repository)")
    args = parser.parse_args()

    base, files = publish_set(args)
    terms, allowed = read_terms()
    values = local_values()

    all_problems: list[str] = []
    all_notes: list[str] = []
    scanned = 0
    for path in files:
        if path.resolve() == SELF:
            continue
        if is_local_config_name(path.name):
            rel = str(path.relative_to(base))
            all_problems.append("%s: local configuration file in publish set" % rel)
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = str(path.relative_to(base))
        scanned += 1
        probs, notes = check_text(rel, text, terms=terms, values=values, allowed=allowed)
        all_problems.extend(probs)
        all_notes.extend(notes)

    for note in all_notes[:20]:
        print("note:", note)
    if len(all_notes) > 20:
        print("note: ... and %d more 12-digit numbers" % (len(all_notes) - 20))
    if all_problems:
        for prob in all_problems:
            print("FAIL:", prob, file=sys.stderr)
        print("prepublish_scan: %d problem(s) in %d scanned files" % (len(all_problems), scanned), file=sys.stderr)
        return 1
    print("prepublish_scan: OK (%d files scanned, 0 problems)" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
