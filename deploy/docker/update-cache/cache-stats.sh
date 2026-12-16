#!/bin/sh
# Trefferquote des Update-Caches:
#   docker compose exec update-cache sh /cache-stats.sh [Tage]
# Zählt HIT/MISS je Anfrage und Byte-Menge aus dem Cache-Protokoll.
DAYS="${1:-7}"
LOG=/var/log/nginx/cache.log
[ -f "$LOG" ] || { echo "noch kein Protokoll ($LOG)"; exit 0; }
SINCE=$(date -u -d "@$(( $(date +%s) - DAYS*86400 ))" +%Y-%m-%dT%H:%M 2>/dev/null || echo "")
awk -v since="$SINCE" '
  since != "" && substr($1,1,16) < since { next }
  { st=$NF; sub("cache=","",st); n[st]++; b[st]+=$(NF-1); total++; bytes+=$(NF-1) }
  END {
    if (total == 0) { print "keine Anfragen im Zeitraum"; exit }
    printf "Anfragen gesamt: %d, Daten: %.1f GB\n", total, bytes/1e9
    for (s in n) printf "  %-8s %8d Anfragen (%5.1f %%)  %8.2f GB (%5.1f %%)\n", s, n[s], 100*n[s]/total, b[s]/1e9, (bytes ? 100*b[s]/bytes : 0)
    hit = n["HIT"] + 0; hb = b["HIT"] + 0
    printf "Trefferquote: %.1f %% der Anfragen, %.1f %% der Daten aus dem Cache\n", 100*hit/total, (bytes ? 100*hb/bytes : 0)
  }' "$LOG"
