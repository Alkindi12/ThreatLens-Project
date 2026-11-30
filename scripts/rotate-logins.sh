#!/usr/bin/env bash
# Give the 3 limited logins new random passwords and store each address as a GitHub secret
# only after that login has been tested (issue #18). The owner runs this in their OWN terminal.
#
#   bash scripts/rotate-logins.sh <neon-host>      e.g. ep-xxx.c-8.eu-central-1.aws.neon.tech
#
# Copy the host EXACTLY from Neon -> Connect (the part between @ and /). Newer projects have a
# cell part such as .c-8. in it; without it Neon answers every login 'password authentication
# failed', the same as a wrong password (G1 set-up, 21 Nov 2026).
#
# 1. makes 3 random 32-character passwords (nothing is printed)
# 2. puts the 3 ALTER ROLE lines on the clipboard -> paste and Run them in the Neon SQL Editor
# 3. logs in as each role with psql from this machine
# 4. saves COLLECTOR_/READER_/RETENTION_DATABASE_URL only for the logins that worked
# Afterwards: Actions -> maintenance -> check-logins confirms GitHub's copies work too.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
export DISPLAY="${DISPLAY:-:0.0}"
HOST="${1:-}"
DB="${THREATLENS_DB:-threatlens}"
REPO="${THREATLENS_REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"   # default: this checkout's repository
ROLES=(collector reader retention)

[[ "$HOST" =~ ^[A-Za-z0-9.-]+\.neon\.tech$ ]] || { echo "usage: bash scripts/rotate-logins.sh <host ending in .neon.tech>"; exit 2; }
if [[ ! "$HOST" =~ \.c-[0-9]+\. ]]; then
  echo "Warning: the host has no .c-<number>. part. Most Neon projects have one (e.g. ep-xxx.c-8.eu-central-1.aws.neon.tech)."
  echo "Copy it exactly from Neon -> Connect. Without it every login fails as 'password authentication failed'."
  read -r -p "Use '$HOST' anyway? [y/N] " yn
  [[ "$yn" =~ ^[Yy]$ ]] || exit 2
fi
for tool in openssl xclip psql gh; do command -v "$tool" >/dev/null || { echo "missing tool: $tool"; exit 2; }; done

declare -A PW
for r in "${ROLES[@]}"; do
  PW[$r]="$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=\n')"   # 32 URL-safe characters
done

sql=""
for r in "${ROLES[@]}"; do sql+="ALTER ROLE threatlens_$r PASSWORD '${PW[$r]}';"$'\n'; done
printf '%s' "$sql" | xclip -selection clipboard
unset sql

cat <<'EOF'

The 3 ALTER ROLE lines are on your clipboard (nothing else needs copying).
  1. Neon -> SQL Editor (database threatlens): click in the editor, Ctrl+A, Ctrl+V
  2. Run -> each line must answer ALTER ROLE, no red error
  3. Ctrl+A, Delete   (so the passwords do not stay on screen)
EOF
read -r -p "Press Enter here after Run showed ALTER ROLE ... "

ok=0
for r in "${ROLES[@]}"; do
  user="threatlens_$r"
  got=""
  for attempt in 1 2 3; do
    if got="$(PGPASSWORD="${PW[$r]}" PGCONNECT_TIMEOUT=20 psql \
          "host=$HOST dbname=$DB user=$user sslmode=require" -tAc 'select current_user' 2>&1)" \
       && [ "$got" = "$user" ]; then
      break
    fi
    reason="$(grep -o -m1 -E 'password authentication failed|does not exist|timeout expired|could not translate host name' <<<"$got" || head -n1 <<<"$got" | cut -c1-160)"   # psql never prints the password
    echo "  $user: test $attempt/3 failed: $reason"
    got=""
    [ $attempt -lt 3 ] && read -r -p "  Check the Neon result (did Run say ALTER ROLE?), then press Enter to test again ... "
  done
  if [ "$got" = "$user" ]; then
    fmt='postgresql://%s:%s@%s/%s?sslmode=require'   # pragma: allowlist secret (template, no value)
    printf "$fmt" "$user" "${PW[$r]}" "$HOST" "$DB" \
      | gh secret set "$(tr a-z A-Z <<<"$r")_DATABASE_URL" --repo "$REPO" >/dev/null
    echo "  $user: login OK -> $(tr a-z A-Z <<<"$r")_DATABASE_URL saved"
    ok=$((ok+1))
  else
    echo "  $user: NOT saved (its secret is unchanged)"
  fi
done

printf '' | xclip -selection clipboard   # clear the clipboard
unset PW
echo
echo "$ok of 3 logins tested and saved."
[ "$ok" -eq 3 ]
