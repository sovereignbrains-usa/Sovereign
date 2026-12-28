#!/bin/sh
# Pull the latest signed Sovereign release onto this mirror (or into the folder
# given: sync-updates-test.sh).
# A failure leaves whatever is already published where it is.
set -eu

ROOT=${1:-/var/www/sovereign-updates}
SRC=https://github.com/sovereignbrains-usa/Sovereign/releases/latest/download/update.json
KEEP=3
# The release keys the client carries: src/tray/update.h, kUpdateKeys (sync-updates-test.sh
# holds them together). X then Y.
KEYS='8e2407a56afcc8f33edd87411a0c2d637541163c583a97ae112276ad5ddbda0f38dbcf24a83f24eb944261adccd7c0911a6cb1dfe0934e3147e3b5d3d89fc7a5
c470fd7636c973f205a8701b9a7a2b7097765f8b0741c9928e7d46f2e25529cde8c917507523bf0515eeb997e1f6c1093fcba35a649e25c631452b6d5c938034'

mkdir -p "$ROOT/.incoming"
tmp="$ROOT/.incoming/update.json"
inst="$ROOT/.incoming/installer"
sign="$ROOT/.incoming/sign"
cleanup() {
  rm -f "$sign".*
  # Under set -e dash exits with the trap's last status: a false test here would
  # turn a published release into a failed run.
  if [ -n "${tmp:-}" ]; then rm -f "$tmp"; fi
  if [ -n "${inst:-}" ]; then rm -f "$inst"; fi
}
trap cleanup EXIT

if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$tmp" "$SRC"; then
  echo "sovereign-updates: update.json not fetched" >&2
  exit 1
fi

if [ -f "$ROOT/update.json" ] && cmp -s "$tmp" "$ROOT/update.json"; then
  exit 0
fi

# The client checks the signature itself; here it keeps a description that isn't
# ours - someone else's hand in the GitHub account - from taking the place of
# the one that is, on the very host that is there for that day.
signature=$(jq -er '.signature' "$tmp")
if ! printf '%s\n' "$signature" | grep -Eq '^[0-9a-f]{128}$'; then
  echo "sovereign-updates: bad signature" >&2
  exit 1
fi
jq -ej '.signed' "$tmp" > "$sign.text"
# r then s, in hex, to the DER openssl reads; a public key the same way.
cat > "$sign.conf" <<EOF
asn1=SEQUENCE:signature
[signature]
r=INTEGER:0x$(printf '%s' "$signature" | cut -c1-64)
s=INTEGER:0x$(printf '%s' "$signature" | cut -c65-128)
EOF
openssl asn1parse -genconf "$sign.conf" -noout -out "$sign.der"
ours=
for key in $KEYS; do
  cat > "$sign.conf" <<EOF
asn1=SEQUENCE:public
[public]
algorithm=SEQUENCE:algorithm
key=FORMAT:HEX,BITSTRING:04$key
[algorithm]
type=OID:id-ecPublicKey
curve=OID:prime256v1
EOF
  openssl asn1parse -genconf "$sign.conf" -noout -out "$sign.key"
  if openssl dgst -sha256 -keyform DER -verify "$sign.key" -signature "$sign.der" "$sign.text" > /dev/null 2>&1; then
    ours=yes
  fi
done
if [ -z "$ours" ]; then
  echo "sovereign-updates: not signed by a release key" >&2
  exit 1
fi

desc=$(jq -er '.signed' "$tmp")
version=$(printf '%s' "$desc" | jq -er '.version')
sha=$(printf '%s' "$desc" | jq -er '.sha256')
size=$(printf '%s' "$desc" | jq -er '.size')

if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "sovereign-updates: bad version" >&2
  exit 1
fi
if ! printf '%s\n' "$sha" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "sovereign-updates: bad sha256" >&2
  exit 1
fi
if ! printf '%s\n' "$size" | grep -Eq '^[0-9]+$'; then
  echo "sovereign-updates: bad size" >&2
  exit 1
fi

# An older release that is the "latest" again is signed as well as it ever was.
published=$(jq -r '.signed | fromjson | .version' "$ROOT/update.json" 2> /dev/null || true)
if [ -n "$published" ] && [ "$published" != "$version" ] &&
  [ "$(printf '%s\n%s\n' "$published" "$version" | sort -V | tail -n 1)" = "$published" ]; then
  echo "sovereign-updates: $version is older than $published, already here" >&2
  exit 1
fi

name="Sovereign-Setup-${version}.exe"
url="https://github.com/sovereignbrains-usa/Sovereign/releases/download/v${version}/${name}"
if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$inst" "$url"; then
  echo "sovereign-updates: installer not fetched" >&2
  exit 1
fi

actual=$(sha256sum "$inst" | awk '{print $1}')
if [ "$actual" != "$sha" ]; then
  echo "sovereign-updates: sha256 mismatch" >&2
  exit 1
fi
got=$(wc -c < "$inst" | tr -d ' ')
if [ "$got" != "$size" ]; then
  echo "sovereign-updates: size mismatch" >&2
  exit 1
fi

# The installer first, then the description, so a client that just saw update.json
# can already fetch the file it names. Both moves stay on this filesystem.
dir="$ROOT/v${version}"
mkdir -p "$dir"
mv -f "$inst" "$dir/$name"
inst=
chmod 644 "$dir/$name"
mv -f "$tmp" "$ROOT/update.json"
tmp=
chmod 644 "$ROOT/update.json"

# The newest KEEP version directories, by the time the installer landed.
find "$ROOT" -mindepth 1 -maxdepth 1 -type d -name 'v[0-9]*' -printf '%T@ %p\n' |
  sort -nr |
  awk -v keep="$KEEP" 'NR > keep { print $2 }' |
  while IFS= read -r old; do
    case $old in
      "$ROOT"/v*) rm -rf "$old" ;;
    esac
  done
