# Security policy

ThreatLens reports on security; it should hold itself to the same standard.

## Reporting a vulnerability in ThreatLens

Please **do not open a public issue** for a security problem in this project.

Use GitHub's private vulnerability reporting: **Security tab → "Report a
vulnerability"**.

You should get an acknowledgement within 3 days. Please include steps to
reproduce and the impact you see.

## Scope

In scope: the collectors, the database layer, the published JSON files, the
static page, and the GitHub Actions workflows in this repository — for
example injection through fetched feed text, secret exposure in workflows,
or a way to make the page execute untrusted content.

Out of scope: vulnerabilities in the upstream sources themselves (report those
to the source), and the content of the news we link to.

## What we do on our side

* All text from feeds is treated as untrusted and escaped before display.
* Secrets live only in GitHub Actions secrets; nothing secret is committed.
* Workflow tokens are least-privilege and third-party actions are pinned to
  full commit SHAs.
* Dependencies are pinned with checksums and checked for known
  vulnerabilities; code and secret scanners run on every pull request.
* Downloads and unpacked files have size limits; secrets are redacted from
  logs, stored errors and the published status file.

What ThreatLens touches, what it never does, and how to run it safely:
[docs/security.md](docs/security.md).
* Dependencies are scanned on every change (from Stage 1 CI onward).
