#!/usr/bin/env bash
# Install PostgreSQL client tools (pg_dump, pg_restore) of a given major version on an
# Ubuntu GitHub runner, from the official PostgreSQL apt repository (issue #15).
# pg_dump must be at least the server's version (Neon: 18; CI test server: 17).
#
#   scripts/install-pg-client.sh 18
#
# The repository signing key is checked against its published fingerprint
# (https://www.postgresql.org/download/linux/ubuntu/) before apt trusts it.
set -euo pipefail
major="${1:?usage: install-pg-client.sh MAJOR}"
[[ "$major" =~ ^[0-9]+$ ]] || { echo "major version must be a number" >&2; exit 2; }
fingerprint="B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"  # public key fingerprint # pragma: allowlist secret
key=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc

tmp="$(mktemp)"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp" https://www.postgresql.org/media/keys/ACCC4CF8.asc
got="$(gpg --show-keys --with-colons "$tmp" | awk -F: '$1=="fpr"{print $10; exit}')"
if [ "$got" != "$fingerprint" ]; then
  echo "PostgreSQL signing key fingerprint mismatch: got '$got'" >&2
  exit 1
fi
sudo install -d /usr/share/postgresql-common/pgdg
sudo install -m 0644 "$tmp" "$key"
rm -f "$tmp"
codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"
echo "deb [signed-by=$key] https://apt.postgresql.org/pub/repos/apt ${codename}-pgdg main" |
  sudo tee /etc/apt/sources.list.d/pgdg.list >/dev/null
sudo apt-get update -qq -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/pgdg.list \
  -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
sudo apt-get install -y -qq --no-install-recommends "postgresql-client-${major}"
# put this version first on PATH for later steps
echo "/usr/lib/postgresql/${major}/bin" >> "${GITHUB_PATH:-/dev/null}"
"/usr/lib/postgresql/${major}/bin/pg_dump" --version
