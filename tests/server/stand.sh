#!/usr/bin/env bash
# The server's scripts of "Свой сервер" (src/tray/own_flow.cpp: kLook, kInstall) as they are, on a Debian
# 13 with systemd in a container: packetlab put anew, then REALITY's sites changed ("sites") - done, asked
# twice, put back, nothing to change to, the site gone. Needs docker; GitHub's ubuntu runner has it.
#
# The "neighbours" are nginx on the containers' own network (172.30.0.0/22) with certificates of a CA the
# server trusts; one of them takes only P-256, which openssl gets through and REALITY (X25519) doesn't:
# the way to a site that passes every check and still lets nobody in.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp="$(mktemp -d)"
failed=0

SERVER=172.30.0.10
NET=$SERVER/22
MODS=reality,anytls-reality,hy2
CORE="$(head -n1 tools/codegen/sing-box.version | tr -d 'v\r\n ')"

cleanup() {
  docker rm -f sov good spare p256 >/dev/null 2>&1 || true
  docker network rm sovnet >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failed=1; }
check() {  # what, command...
  local what="$1"
  shift
  if "$@"; then ok "$what"; else bad "$what"; fi
}
in_server() { docker exec -i sov "$@"; }

python3 - "$tmp" <<'PY'
import sys
src = open("src/tray/own_flow.cpp", encoding="utf-8").read()
def script(name):
    at, out = src.index("std::string_view %s = " % name), []
    while True:
        a = src.index('R"sh(', at) + 5
        b = src.index(')sh"', a)
        out.append(src[a:b])
        at = b + 4
        if src[at] == ";":
            return "".join(out)
for name, file in (("kLook", "look.sh"), ("kInstall", "install.sh")):
    with open(sys.argv[1] + "/" + file, "w", encoding="utf-8", newline="\n") as f:
        f.write(script(name))
PY
shellcheck -s sh -S error "$tmp/look.sh" "$tmp/install.sh"

# The neighbours.
(
  cd "$tmp"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=stand" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout site.key -out site.csr -subj "/CN=stand.test" 2>/dev/null
  printf 'subjectAltName=DNS:*.stand.test\n' >ext
  openssl x509 -req -in site.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out site.crt 2>/dev/null
  chmod 644 site.key
  site='listen 443 ssl; http2 on; ssl_protocols TLSv1.3; ssl_certificate /s/site.crt; ssl_certificate_key /s/site.key;'
  printf 'server { %s location / { return 200 "hi"; } }\n' "$site" >good.conf
  printf 'server { %s ssl_ecdh_curve prime256v1; location / { return 200 "hi"; } }\n' "$site" >p256.conf
)
chmod 755 "$tmp"
docker network create --subnet 172.30.0.0/22 sovnet >/dev/null
nginx() {  # name, address, config
  docker run -d --name "$1" --network sovnet --ip "$2" -v "$tmp:/s:ro" -v "$tmp/$3:/etc/nginx/conf.d/default.conf:ro" \
    nginx:stable >/dev/null
}
nginx good 172.30.0.20 good.conf
nginx spare 172.30.0.21 good.conf
nginx p256 172.30.0.30 p256.conf

docker build -q -t sov-debian - >/dev/null <<'DOCKER'
FROM debian:13
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv dbus iproute2 procps python3 curl ca-certificates openssl >/dev/null
CMD ["/sbin/init"]
DOCKER
# api.ipify.org refuses here: packetlab then takes its address from the box, and not the runner's outer one.
docker run -d --name sov --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --network sovnet --ip $SERVER \
  --add-host api.ipify.org:172.30.0.1 \
  --add-host a.stand.test:172.30.0.20 --add-host b.stand.test:172.30.0.20 --add-host c.stand.test:172.30.0.21 \
  --add-host p256.stand.test:172.30.0.30 sov-debian >/dev/null
for _ in $(seq 30); do
  case "$(in_server systemctl is-system-running 2>/dev/null || true)" in running | degraded) break ;; esac
  sleep 1
done
docker cp -q "$tmp/ca.crt" sov:/usr/local/share/ca-certificates/stand.crt
in_server update-ca-certificates >/dev/null 2>&1
docker cp -q "$tmp/install.sh" sov:/root/install.sh
in_server sh -n /root/install.sh

# The install with the line's values ("SOV_X=..."), its output in $tmp/out; the config not shown.
run() {
  local values=()
  for v in "$@"; do values+=(-e "$v"); done
  echo "--- install $*"
  local code=0
  docker exec -e ADDR=$SERVER -e SOV_MODS=$MODS -e SOV_TUNE=0 -e SOV_UFW=keep "${values[@]}" sov \
    sh -c 'umask 022; exec sh /root/install.sh' >"$tmp/out" 2>&1 </dev/null || code=$?
  awk '/^@@sov end/ {c = 0} !c {print "  | " $0} /^@@sov config/ {c = 1}' "$tmp/out" | tail -n "${LINES_SHOWN:-60}"
  # The last config said, as the client takes it.
  awk '/^@@sov config/ {c = 1; t = ""; next} /^@@sov end/ {c = 0} c {t = t $0 "\n"} END {printf "%s", t}' \
    "$tmp/out" >"$tmp/config"
  return $code
}
says() { grep -qF -- "$1" "$tmp/out"; }
look() { docker exec -i sov sh -s <"$tmp/look.sh" | grep '^site=' | tee /dev/stderr; }
meta() { in_server python3 -c 'import json, sys; print(json.load(open("/etc/packetlab/meta.json"))[sys.argv[1]])' "$1"; }
sums() { in_server sh -c 'cd /etc && stat -c "%n %a %U:%G" sing-box/config.json haproxy/haproxy.cfg packetlab/meta.json &&
  sha256sum sing-box/config.json haproxy/haproxy.cfg packetlab/meta.json'; }
modes() { sums | sed -n 1,3p; }  # not head: it closes the pipe on docker exec
# The three files with the sites' names taken out: what has to stay as it was. Without packetlab's _target
# keys: the change writes them on purpose, checked apart.
nameless() {
  in_server python3 - "$@" <<'PY'
import json, re, sys
text = ""
for f in ("sing-box/config.json", "haproxy/haproxy.cfg", "packetlab/meta.json"):
    t = open("/etc/" + f, encoding="utf-8").read()
    if not f.endswith("cfg"):
        d = {k: v for k, v in json.loads(t).items() if not k.endswith("_target")}
        t = json.dumps(d, sort_keys=True, indent=1)
    text += t
for name in sys.argv[1:]:
    text = re.sub(r"(?<![\w.])" + re.escape(name) + r"(?![\w.])", "SITE", text)
print(text)
PY
}
names() { python3 -c 'import json, sys
print(" ".join(sorted({o["tls"]["server_name"] for o in json.load(open(sys.argv[1]))["outbounds"] if (o.get("tls") or {}).get("reality")})))' "$tmp/config"; }

echo "=== anew, packetlab's own sites"
LINES_SHOWN=25 run SOV_UPGRADE=0 "SOV_CORE=$CORE" || { bad "the install"; tail -n 60 "$tmp/out" | grep -v '"' ; exit 1; }
check "done" says "@@sov done"
check "sing-box $CORE" test "$(in_server sing-box version | awk 'NR == 1 {print $3}')" = "$CORE"
R="$(meta reality_sni)"
A="$(meta anytls-reality_sni)"
check "the address is the box's" test "$(meta ip)" = "$SERVER"
# The stand's names are in /etc/hosts only.
in_server python3 - <<'PY'
import json
path = "/etc/sing-box/config.json"
d = json.load(open(path))
d["dns"] = {"servers": [{"type": "local", "tag": "google"}]}
with open(path, "w") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
PY
in_server systemctl restart sing-box
sites="$(look)"
check "the look: both far" test "$sites" = "site=reality $R far
site=anytls-reality $A far"
before="$(nameless "$R" "$A")"
was="$(modes)"

echo "=== changed to neighbours"
run "SOV_SITES=reality:$R,anytls-reality:$A" SOV_SNI=a.stand.test,b.stand.test "SOV_SNI_NET=$NET" || bad "the exit code"
check "said" says "@@sov ok sites $R → a.stand.test, $A → b.stand.test"
check "the config given before the change and at the end" test "$(grep -c '^@@sov config' "$tmp/out")" = 2
check "before the restart" test "$(grep -nF '@@sov config' "$tmp/out" | head -n1 | cut -d: -f1)" -lt \
  "$(grep -nF 'sing-box restarts in a moment' "$tmp/out" | tail -n1 | cut -d: -f1)"
check "the new names in it" test "$(names)" = "a.stand.test b.stand.test"
sites="$(look)"
check "the look: both near" test "$sites" = "site=reality a.stand.test near
site=anytls-reality b.stand.test near"
check "packetlab's own reinstall would take them too" test "$(meta reality_target) $(meta anytls-reality_target)" = \
  "a.stand.test b.stand.test"
check "nothing else changed" diff <(echo "$before") <(nameless a.stand.test b.stand.test)
check "the files' owners and modes" test "$(modes)" = "$was"
check "only the old files are kept" test "$(in_server sh -c 'ls /var/lib/sovereign/sites; stat -c %a /var/lib/sovereign/sites')" = "old
700"

echo "=== asked again"
kept="$(sums)"
run "SOV_SITES=reality:$R,anytls-reality:$A" SOV_SNI=c.stand.test "SOV_SNI_NET=$NET" || bad "the exit code"
check "left" says "@@sov skip sites уже сменён: a.stand.test, b.stand.test"
check "the files as they were" test "$(sums)" = "$kept"

echo "=== a site REALITY doesn't get through with"
run SOV_SITES=reality:a.stand.test SOV_SNI=p256.stand.test "SOV_SNI_NET=$NET" || bad "the exit code"
check "tried" says "reality: a.stand.test -> p256.stand.test"
check "put back" says "@@sov warn sites с новым сайтом REALITY не пропускает, вернул прежний"
check "the files as they were, to the byte" test "$(sums)" = "$kept"
check "the last config has the old names" test "$(names)" = "a.stand.test b.stand.test"

echo "=== none to change to"
run SOV_SITES=reality:a.stand.test SOV_SNI=b.stand.test,www.python.org "SOV_SNI_NET=$NET" || bad "the exit code"
check "said" says "@@sov warn sites подходящего соседа не нашлось, сайт прежний: a.stand.test"
check "the files as they were" test "$(sums)" = "$kept"

echo "=== the site is gone"
docker stop good >/dev/null
sites="$(look)"
check "the look: both gone" test "$sites" = "site=reality a.stand.test gone
site=anytls-reality b.stand.test gone"
run SOV_SITES=reality:a.stand.test SOV_SNI=c.stand.test "SOV_SNI_NET=$NET" || bad "the exit code"
check "changed" says "@@sov ok sites a.stand.test → c.stand.test"

[ "$failed" = 0 ] && echo "all good"
exit "$failed"
