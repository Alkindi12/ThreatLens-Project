# Locked dependencies

Every package ThreatLens or CI installs is pinned here with its SHA-256 checksums
(issue #37). CI installs only these files (`pip install --require-hashes -r …`)
and checks them for known vulnerabilities on every pull request.

| File | Used by | Made from |
| --- | --- | --- |
| `run.txt` | the update workflow, running ThreatLens | `pyproject.toml` |
| `ci.txt` | the test workflow | `pyproject.toml` with the `test` extra |
| `security.txt` | the security check (pip-audit, bandit, detect-secrets) | `security.in` |

To change a dependency, edit `pyproject.toml` (or `security.in`), then regenerate with pip-tools:

```
pip-compile --generate-hashes --strip-extras --allow-unsafe -o requirements/run.txt pyproject.toml
pip-compile --generate-hashes --strip-extras --allow-unsafe --extra test -o requirements/ci.txt pyproject.toml
pip-compile --generate-hashes --allow-unsafe -o requirements/security.txt requirements/security.in
```

Review the diff in a pull request like any other code change.
