"""Setup check for your own copy of ThreatLens (Stage 5, self-hosting).

    python -m threatlens.doctor             # this computer: Python, tools, settings (no network)
    python -m threatlens.doctor --online    # + log in with each database address (read only)
    python -m threatlens.doctor --github    # + compare your repository's Actions secrets and
                                            #   variables with what the workflows use (gh CLI)

Read only. It never prints a secret, an address or a key: only whether each one is set and
looks right. Exit code 0 when nothing FAILs (WARN lines are optional features left off).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess  # nosec B404 # fixed argument lists only (gh, tool --version), never a shell
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .http import REPO_RE
from .roles import LOGIN_SECRETS, check_login

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
MIN_PYTHON = (3, 12)
MIN_PASSPHRASE = 20                       # threatlens.backup.MIN_PASSPHRASE (kept in step by a test)
LOGINS = {var: role for role, var in LOGIN_SECRETS.items()}   # secret name -> login it must be
# Secrets and variables a copy can leave out, and what is lost without them. Anything else the
# workflows use is required.
OPTIONAL = {
    "NVD_API_KEY": "NVD is fetched without a key: slower, stricter rate limit",  # pragma: allowlist secret (a description)
    "GEMINI_API_KEY": "no AI summaries (Stage 4); the feed works without them",  # pragma: allowlist secret (a description)
    "GROQ_API_KEY": "no backup AI model when Gemini is busy (1.2); everything else works",  # pragma: allowlist secret (a description)
    "GROQ_MODEL": "the default Groq model is used",
    "AI_LIMITS": "the admin page measures AI use against the free limits known on 2026-12-03 (1.2)",
    "THREATLENS_BACKUP_PASSPHRASE": "nightly encrypted backups need it (with variable THREATLENS_BACKUP=on)",  # nosec B105 # pragma: allowlist secret (a description, not a password)
    "EXPLAIN_ENABLED": "AI summaries stay off until this is 'true'",
    "EXPLAIN_ARABIC": "summaries are English only",
    "GEMINI_MODEL": "the default model is used",
    "THREATLENS_BACKUP": "backups stay off until this is 'on'",
    "DIGEST_ENABLED": "no weekly summary email until this is 'true' (docs/digest.md)",
    "DIGEST_AI": "the weekly email has no AI overview and no extra summaries until this is 'true' (1.2)",
    "SMTP_USER": "the weekly summary email needs it",
    "SMTP_PASSWORD": "the weekly summary email needs it (an app password)",  # nosec B105 # pragma: allowlist secret (a description, not a password)
    "DIGEST_TO": "the weekly summary email needs it (where to send)",
    "SMTP_HOST": "smtp.gmail.com is used",
    "SMTP_PORT": "465 is used",
    "DIGEST_FROM": "the sender is SMTP_USER",
    "THREATLENS_SITE_URL": "RSS/JSON feed entries carry no link to the page (set it when the page is public)",
    "PHONE_SITE": "no phone site until this is 'on' (docs/phone-site.md)",
    "CLOUDFLARE_API_TOKEN": "the phone site needs it (Workers Scripts: Edit)",  # pragma: allowlist secret (a description)
    "CLOUDFLARE_ACCOUNT_ID": "the phone site needs it",
    "PHONE_KV_ID": "the phone site needs it (failed-login counters)",
    "PHONE_WORKER_NAME": "the phone site's Worker is called threatlens-phone",
}
PHONE_NEEDS = (("secret", "CLOUDFLARE_API_TOKEN"), ("variable", "CLOUDFLARE_ACCOUNT_ID"), ("variable", "PHONE_KV_ID"))
USES = re.compile(r"\b(secrets|vars)\.([A-Z][A-Z0-9_]*)\b")   # in ${{ }} and in bare `if:` lines

OK, WARN, FAIL = "OK", "WARN", "FAIL"


@dataclass(frozen=True)
class Check:
    level: str
    name: str
    detail: str


# ---------------------------------------------------------------------------
# Pure checks (tested in tests/test_doctor.py)
# ---------------------------------------------------------------------------


def check_python(version: tuple[int, ...] = tuple(sys.version_info[:3])) -> Check:
    have = ".".join(map(str, version))
    if tuple(version[:2]) >= MIN_PYTHON:
        return Check(OK, "python", have)
    return Check(FAIL, "python", f"{have}; ThreatLens needs {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer")


def check_tools(which: Callable[[str], str | None] = shutil.which) -> list[Check]:
    """pg_dump and gpg are needed only for backups and restores; gh only for --github."""
    out = []
    for tool, why in (("pg_dump", "backups and restores"), ("gpg", "encrypted backups"),
                      ("gh", "--github and the owner scripts")):
        out.append(Check(OK, tool, "found") if which(tool) else Check(WARN, tool, f"not found: needed for {why}"))
    return out


def check_dsn(name: str, value: str | None, *, required: bool) -> Check:
    """Shape of a database address, without showing it."""
    if not value or not value.strip():
        return Check(FAIL if required else WARN, name, "not set")
    v = value.strip()
    if not v.startswith(("postgresql://", "postgres://")):
        return Check(FAIL, name, "not a database address (must start with postgresql://)")
    host = re.sub(r"^postgres(ql)?://(?:[^@/]*@)?", "", v).split("/", 1)[0].rsplit(":", 1)[0].strip("[]")
    loopback = host in ("localhost", "127.0.0.1", "::1", "")
    if not loopback and "sslmode=require" not in v and "sslmode=verify" not in v:
        return Check(WARN, name, "set, but no sslmode=require: a remote database should be reached over TLS")
    return Check(OK, name, "set (local)" if loopback else "set")


def check_settings(env: Mapping[str, str], *, local_run: bool = True) -> list[Check]:
    """What this computer's environment gives a run. Values are never shown.

    local_run=False (--github): the copy runs in GitHub Actions, so a missing local
    database address is only a WARN.
    """
    out = []
    logins = [k for k in LOGINS if env.get(k)]
    if logins:      # the GitHub Actions layout, copied to this computer
        out += [check_dsn(k, env.get(k), required=True) for k in LOGINS]
    else:           # a single local database
        out.append(check_dsn("DATABASE_URL", env.get("DATABASE_URL"), required=local_run))
    for key, lost in (("NVD_API_KEY", OPTIONAL["NVD_API_KEY"]), ("GEMINI_API_KEY", OPTIONAL["GEMINI_API_KEY"]),
                      ("GROQ_API_KEY", OPTIONAL["GROQ_API_KEY"])):
        out.append(Check(OK, key, "set") if env.get(key, "").strip() else Check(WARN, key, f"not set: {lost}"))
    p = env.get("THREATLENS_BACKUP_PASSPHRASE", "")
    if not p:
        out.append(Check(WARN, "THREATLENS_BACKUP_PASSPHRASE", f"not set: {OPTIONAL['THREATLENS_BACKUP_PASSPHRASE']}"))
    elif len(p) < MIN_PASSPHRASE:
        out.append(Check(FAIL, "THREATLENS_BACKUP_PASSPHRASE", f"shorter than {MIN_PASSPHRASE} characters"))
    else:
        out.append(Check(OK, "THREATLENS_BACKUP_PASSPHRASE", "set"))
    url = env.get("THREATLENS_CONTACT_URL", "").strip()
    repo = env.get("GITHUB_REPOSITORY", "").strip()
    if url:
        good = url.startswith("https://") and len(url) <= 200 and not any(c.isspace() or c in "()" for c in url)
        out.append(Check(OK if good else FAIL, "THREATLENS_CONTACT_URL",
                         "set" if good else "must be an https:// address without spaces or brackets"))
    elif repo:
        out.append(Check(OK if REPO_RE.fullmatch(repo) else FAIL, "GITHUB_REPOSITORY",
                         "used as the contact address" if REPO_RE.fullmatch(repo) else "not owner/name"))
    else:
        out.append(Check(WARN, "THREATLENS_CONTACT_URL",
                         "not set: sources are fetched without a contact address (set it to your repository or site)"))
    return out


def workflow_uses(root: Path = WORKFLOWS) -> dict[str, set[str]]:
    """Every secrets.X and vars.X the workflows read: {"secrets": {...}, "vars": {...}}."""
    found: dict[str, set[str]] = {"secrets": set(), "vars": set()}
    for f in sorted(root.glob("*.yml")):
        code = "\n".join(ln for ln in f.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#"))
        for kind, name in USES.findall(code):
            found[kind].add(name)
    found["secrets"].discard("GITHUB_TOKEN")    # given by GitHub to every run
    return found


def compare_repo(uses: Mapping[str, set[str]], secrets: set[str], variables: Mapping[str, str]) -> list[Check]:
    """Repository secrets/variables against what the workflows read. Variable values are shown
    only for the switches (EXPLAIN_*, THREATLENS_BACKUP, GEMINI_MODEL), which are not secret."""
    out = []
    for name in sorted(uses["secrets"]):
        if name in secrets:
            out.append(Check(OK, f"secret {name}", "set"))
        elif name in OPTIONAL:
            out.append(Check(WARN, f"secret {name}", f"not set: {OPTIONAL[name]}"))
        else:
            out.append(Check(FAIL, f"secret {name}", "not set: the workflows need it (docs/self-hosting.md)"))
    for name in sorted(uses["vars"]):
        if name in variables:
            out.append(Check(OK, f"variable {name}", repr(variables[name])[:40]))
        else:
            out.append(Check(WARN if name in OPTIONAL else FAIL, f"variable {name}",
                             f"not set: {OPTIONAL.get(name, 'the workflows need it')}"))
    if "THREATLENS_BACKUP_PASSPHRASE" not in secrets and variables.get("THREATLENS_BACKUP") == "on":
        out.append(Check(FAIL, "backups", "THREATLENS_BACKUP is 'on' but THREATLENS_BACKUP_PASSPHRASE is not set"))
    if variables.get("DIGEST_ENABLED") == "true":
        for need in ("SMTP_USER", "SMTP_PASSWORD", "DIGEST_TO"):
            if need not in secrets:
                out.append(Check(FAIL, "weekly summary", f"DIGEST_ENABLED is 'true' but {need} is not set"))
    if variables.get("PHONE_SITE") == "on":
        for kind, need in PHONE_NEEDS:
            if need not in (secrets if kind == "secret" else variables):
                out.append(Check(FAIL, "phone site", f"PHONE_SITE is 'on' but {kind} {need} is not set"))
    if variables.get("EXPLAIN_ENABLED") == "true" and "GEMINI_API_KEY" not in secrets:
        out.append(Check(FAIL, "AI summaries", "EXPLAIN_ENABLED is 'true' but GEMINI_API_KEY is not set"))
    if variables.get("DIGEST_AI") == "true" and not {"GEMINI_API_KEY", "GROQ_API_KEY"} & set(secrets):
        out.append(Check(FAIL, "weekly email AI", "DIGEST_AI is 'true' but neither GEMINI_API_KEY nor GROQ_API_KEY is set"))
    return out


# ---------------------------------------------------------------------------
# Network checks (only with --online / --github)
# ---------------------------------------------------------------------------


def check_logins_online(env: Mapping[str, str]) -> list[Check]:
    out = []
    targets = {k: v for k, v in LOGINS.items() if env.get(k)}
    if not targets:
        return [Check(WARN, "logins", "none of COLLECTOR/READER/RETENTION_DATABASE_URL set here; nothing to try")]
    for var, role in targets.items():
        ok, why = check_login(role, env.get(var))
        out.append(Check(OK if ok else FAIL, f"login {var}", why))
    return out


def gh_json(args: list[str]) -> Any:
    res = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)  # nosec B603 B607
    if res.returncode != 0:
        raise RuntimeError((res.stderr or "gh failed").strip().splitlines()[0][:200])
    return json.loads(res.stdout or "[]")


def check_github(repo: str | None) -> list[Check]:
    if not shutil.which("gh"):
        return [Check(FAIL, "gh", "not found; install the GitHub CLI and run gh auth login")]
    r = ["-R", repo] if repo else []
    try:
        secrets = {s["name"] for s in gh_json(["secret", "list", *r, "--json", "name"])}
        variables = {v["name"]: v.get("value", "") for v in gh_json(["variable", "list", *r, "--json", "name,value"])}
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        return [Check(FAIL, "github", f"could not list secrets/variables: {e}")]
    return compare_repo(workflow_uses(), secrets, variables)


# ---------------------------------------------------------------------------


def report(checks: list[Check]) -> tuple[int, str]:
    width = max((len(c.name) for c in checks), default=10)
    lines = [f"{c.level:4}  {c.name:{width}}  {c.detail}" for c in checks]
    fails = sum(c.level == FAIL for c in checks)
    warns = sum(c.level == WARN for c in checks)
    lines.append("")
    lines.append(f"{fails} FAIL, {warns} WARN" + (": ready" if not fails else ": fix the FAIL lines first"))
    return (1 if fails else 0), "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.doctor", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--online", action="store_true", help="also log in with each database address (read only)")
    ap.add_argument("--github", action="store_true", help="also check the repository's Actions secrets and variables")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY") or None,
                    help="owner/name for --github (default: this checkout's repository)")
    args = ap.parse_args(argv)
    if args.repo and not REPO_RE.fullmatch(args.repo):
        ap.error("--repo must be owner/name")
    checks = [check_python(), *check_tools(), *check_settings(os.environ, local_run=not args.github)]
    if args.online:
        checks += check_logins_online(os.environ)
    if args.github:
        checks += check_github(args.repo)
    code, text = report(checks)
    print(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
