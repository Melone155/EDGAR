#!/bin/sh
# Startet apt-cacher-ng und erlaubt HTTPS nur zu den Domänen aus EDGAR_APT_HTTPS_DOMAINS.
set -eu
list=""
for d in $EDGAR_APT_HTTPS_DOMAINS; do
  case "$d" in *[!a-zA-Z0-9.-]*) echo "apt-cache: ungültige Domäne: $d" >&2; exit 1 ;; esac
  list="$list|$(echo "$d" | sed 's/\./\\./g')"
done
[ -n "$list" ] || { echo "apt-cache: EDGAR_APT_HTTPS_DOMAINS ist leer" >&2; exit 1; }
chown -R apt-cacher-ng:apt-cacher-ng /var/cache/apt-cacher-ng
exec /usr/sbin/apt-cacher-ng -c /etc/apt-cacher-ng ForeGround=1 "PassThroughPattern=^([^/@]+\.)?(${list#|}):443\$"
