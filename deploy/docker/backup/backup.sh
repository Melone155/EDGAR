#!/bin/sh
# Täglicher Datenbank-Dump vor der VM-Sicherung.
#
# Läuft im Container "backup" (deploy/docker/Dockerfile.backup). Legt täglich zur
# Uhrzeit EDGAR_BACKUP_TIME (Standard 01:30, Zeitzone TZ) eine Datei
#   /backup/edgar-JJJJMMTT-HHMMSS.dump   (pg_dump, custom format)
# an und löscht Dumps, die älter als EDGAR_BACKUP_KEEP_DAYS (Standard 7)
# sind. Dazu ein Spiegel der Repository-Dateien und Agent-Pakete unter
#   /backup/files/{repo,releases}/
# Die VM-Sicherung erfasst den Ordner ./backup mit der VM.
#
# Wiederherstellung siehe docs/installation.md.
set -eu

# Dumps enthalten alle Daten: von Anfang an nur für den Besitzer lesbar.
umask 077

BACKUP_TIME="${EDGAR_BACKUP_TIME:-01:30}"
KEEP_DAYS="${EDGAR_BACKUP_KEEP_DAYS:-7}"
export PGHOST=postgres PGUSER=edgar PGDATABASE=edgar
PGPASSWORD="$(cat /run/secrets/db_password)"
export PGPASSWORD

log() { echo "$(date '+%Y-%m-%dT%H:%M:%S%z') backup: $*"; }

dump() {
  ts="$(date '+%Y%m%d-%H%M%S')"
  tmp="/backup/.edgar-$ts.dump.tmp"
  out="/backup/edgar-$ts.dump"
  if pg_dump --format=custom --compress=6 --no-owner --file="$tmp"; then
    mv "$tmp" "$out"
    chmod 600 "$out"
    log "OK $out ($(du -h "$out" | cut -f1))"
    # Erfolgsmarker für Überwachung (Alter dieser Datei prüfen)
    date '+%Y-%m-%dT%H:%M:%S%z' > /backup/LAST_SUCCESS
  else
    rm -f "$tmp"
    log "FEHLER: pg_dump fehlgeschlagen"
    return 1
  fi
  find /backup -maxdepth 1 -name 'edgar-*.dump' -mtime "+$KEEP_DAYS" -print -delete | while read -r f; do log "gelöscht $f"; done
  files
}

# Repository-Dateien und Agent-Pakete spiegeln. Die Dateinamen sind
# SHA-256-Prüfsummen, eine Datei ändert sich also nie: Es werden nur neue
# Dateien kopiert (-n). Gelöschte bleiben im Spiegel erhalten, bis
# EDGAR_BACKUP_KEEP_DAYS nach ihrem Verschwinden vergangen sind.
files() {
  [ -d /data ] || return 0
  for d in repo releases; do
    [ -d "/data/$d" ] || continue
    mkdir -p "/backup/files/$d"
    n=0
    for f in "/data/$d"/*; do
      [ -f "$f" ] || continue
      case "$(basename "$f")" in .*|*.tmp) continue ;; esac
      if [ ! -e "/backup/files/$d/$(basename "$f")" ]; then
        cp -n "$f" "/backup/files/$d/" && n=$((n + 1))
      fi
      touch -c "/backup/files/$d/$(basename "$f")" 2>/dev/null || true
    done
    # im Spiegel, aber nicht mehr im Datenverzeichnis und lange nicht mehr gesehen
    find "/backup/files/$d" -type f -mtime "+$KEEP_DAYS" -delete
    log "Dateien $d: $n neu, $(find "/backup/files/$d" -type f | wc -l) im Spiegel"
  done
  chmod -R go-rwx /backup/files
}

# Einmaliger Lauf: docker compose run --rm backup now
if [ "${1:-}" = "now" ]; then
  dump
  exit $?
fi

log "gestartet, täglicher Dump um $BACKUP_TIME, Aufbewahrung $KEEP_DAYS Tage"
until pg_isready -q; do sleep 5; done

while true; do
  now=$(date +%s)
  target=$(date -d "$(date +%Y-%m-%d) $BACKUP_TIME" +%s 2>/dev/null || date -D '%Y-%m-%d %H:%M' -d "$(date +%Y-%m-%d) $BACKUP_TIME" +%s)
  [ "$target" -le "$now" ] && target=$((target + 86400))
  log "nächster Dump: $(date -d "@$target" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "$target")"
  sleep $((target - now))
  dump || true
done
