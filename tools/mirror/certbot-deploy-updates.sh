#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/caddy-updates.sh: a renewed certificate copied where Caddy
# (user caddy) can read it, and Caddy restarted (its admin endpoint is off, so no reload).
case "$RENEWED_DOMAINS" in *updates.packetlab.tech*) ;; *) exit 0;; esac
install -d -m 750 -o root -g caddy /var/lib/sovereign-updates
install -m 640 -o root -g caddy /etc/letsencrypt/live/updates.packetlab.tech/fullchain.pem /var/lib/sovereign-updates/fullchain.pem
install -m 640 -o root -g caddy /etc/letsencrypt/live/updates.packetlab.tech/privkey.pem /var/lib/sovereign-updates/privkey.pem
systemctl restart caddy
