# updates.packetlab.tech

A pull mirror of the latest Sovereign release. The client asks it for `update.json` after GitHub (`src/tray/update.h`, `kUpdateSources`), and a release names its installer here too (`urls`). It trusts the signature, so this host only has to serve the bytes.

The timer fetches `update.json` from GitHub's latest release. When it changes, the script checks its signature against the release keys (the same as `kUpdateKeys`), reads the version, size and sha256 out of the signed description, downloads that installer, checks both, and publishes `v<version>/Sovereign-Setup-<version>.exe` and then `update.json`. A failed run leaves the files already published alone, and so does a description that isn't signed by those keys or is older than the one here: this host is for the day something is wrong on the other one. The three newest version directories are kept.

`sync-updates-test.sh` runs the script in a temporary folder, with a stand-in for curl (CI's `codegen-drift` job).

## Where it is

Since 10.12.2026 on the US server (Interserver), A and AAAA records, not proxied. Port 443 there belongs to haproxy, which hands TLS on by SNI (the VPN's own names, the other sites); the mirror is one more name in it, served by the Caddy already on the machine, on localhost only:

```
apt-get install -y jq openssl certbot python3-certbot-dns-cloudflare
install -d -m 755 /var/www/sovereign-updates
install -m 755 tools/mirror/sync-updates.sh /usr/local/sbin/sovereign-updates-sync
install -m 644 tools/mirror/sovereign-updates.service /etc/systemd/system/sovereign-updates.service
install -m 644 tools/mirror/sovereign-updates.timer /etc/systemd/system/sovereign-updates.timer
systemctl daemon-reload && systemctl enable --now sovereign-updates.timer

# the certificate by DNS-01 (port 80 is closed); the hook copies it for Caddy on every renewal
install -m 755 tools/mirror/certbot-deploy-updates.sh /etc/letsencrypt/renewal-hooks/deploy/caddy-updates.sh
certbot certonly --dns-cloudflare --dns-cloudflare-credentials /etc/letsencrypt/cloudflare/token.ini \
  --key-type ecdsa -d updates.packetlab.tech --non-interactive --agree-tos
RENEWED_DOMAINS=updates.packetlab.tech /etc/letsencrypt/renewal-hooks/deploy/caddy-updates.sh

# Caddy: append tools/mirror/caddy-updates.conf to /etc/caddy/Caddyfile, then
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && systemctl restart caddy
```

haproxy, in `frontend tls_in` next to the other names, and a backend of its own. The `# sovereign:updates` marker keeps it apart from packetlab's lines, which its modules rewrite:

```
    use_backend updates if { req.ssl_sni -i updates.packetlab.tech }  # sovereign:updates

backend updates  # sovereign:updates
    mode tcp
    server updates 127.0.0.1:8095
```

then `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy` (a reload: the open connections stay).

## On a machine of its own

Without haproxy in front, `nginx-updates.conf` serves the same root on port 80, and certbot adds TLS to it:

```
apt-get install -y jq openssl nginx certbot python3-certbot-nginx
install -m 644 tools/mirror/nginx-updates.conf /etc/nginx/sites-available/sovereign-updates
ln -sf /etc/nginx/sites-available/sovereign-updates /etc/nginx/sites-enabled/sovereign-updates
nginx -t && systemctl reload nginx
certbot --nginx -d updates.packetlab.tech --non-interactive --agree-tos --register-unsafely-without-email --redirect
```

with the mirror's script, service and timer as above. DNS before certbot: an A record for `updates.packetlab.tech` to that machine, not proxied. `systemctl start sovereign-updates.service` runs a sync at once.
