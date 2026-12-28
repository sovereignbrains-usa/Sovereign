#!/bin/sh
# sync-updates.sh in a temporary folder, with curl replaced: what it publishes and what it doesn't.
# The descriptions are the unit tests' (tests/unit/signed_samples.h), signed by the release keys.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
samples="$here/../../tests/unit/signed_samples.h"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

expect() { # <what> <command...>
  what=$1
  shift
  if "$@"; then echo "  ok   $what"; else
    echo "  FAIL $what"
    failures=$((failures + 1))
  fi
}
sample() { sed -n "/$1 =/{n;s/^ *R\"upd(//;s/)upd\"\$//;p;}" "$samples"; }

# curl ... -o <file> <address>: the description, or the installer.
mkdir "$work/bin" "$work/web"
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
case $3 in
  */update.json) cp "$WEB/update.json" "$2" ;;
  *) cp "$WEB/installer" "$2" ;;
esac
EOF
chmod +x "$work/bin/curl"
export WEB="$work/web"
PATH="$work/bin:$PATH"

sync() { sh "$here/sync-updates.sh" "$work/root" 2> "$work/error"; }
refused() { ! sync; }
says() { grep -q "$1" "$work/error"; }
publish() { printf '{"signed":"{\\"version\\":\\"%s\\"}","signature":""}\n' "$1" > "$work/root/update.json"; }
is_new() { cmp -s "$WEB/update.json" "$work/root/update.json"; }

printf installer > "$WEB/installer"
for name in kSignedByPrimary kSignedBySpare; do
  rm -rf "$work/root"
  sample $name > "$WEB/update.json"
  expect "$name is taken" sync
  expect 'and published' is_new
  expect 'with its installer' cmp -s "$WEB/installer" "$work/root/v0.2.0/Sovereign-Setup-0.2.0.exe"
  expect 'nothing else is left' [ -z "$(ls -A "$work/root/.incoming")" ]
  expect 'the same again is nothing to do' sync
done

publish 0.10.0
expect 'an older release is refused' refused
expect 'for being older' says 'older than 0.10.0'
expect 'the newer one stays' grep -q '0\.10\.0' "$work/root/update.json"
publish 0.1.9
expect 'a newer one is taken' sync
expect 'and published' is_new

publish 0.1.9
sample kSignedByTest > "$WEB/update.json"
expect "another key's is refused" refused
expect 'for the key' says 'not signed by a release key'
sample kSignedByPrimary | sed 's/0\.2\.0/0.2.1/' > "$WEB/update.json"
expect 'a changed description is refused' refused
expect 'for the signature' says 'not signed by a release key'
sample kSignedByPrimary | sed 's/"signature":"../"signature":"$(/' > "$WEB/update.json"
expect "a signature that isn't one is refused" refused
expect 'before anything is made of it' says 'bad signature'
sample kSignedByPrimary > "$WEB/update.json"
printf installed > "$WEB/installer"
expect 'another installer is refused' refused
expect 'for its hash' says 'sha256 mismatch'
expect 'and what was published stays' grep -q '0\.1\.9' "$work/root/update.json"

# The keys are the client's.
keys=$(sed -n "/^KEYS='/,/'\$/p" "$here/sync-updates.sh" | grep -Eo '[0-9a-f]{128}')
client=$(sed -n '/kUpdateKeys{/,/};/p' "$here/../../src/tray/update.h" | grep -Eo '[0-9a-f]{128}')
expect "the keys are the client's" [ "$keys" = "$client" ]

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo 'mirror: OK'
