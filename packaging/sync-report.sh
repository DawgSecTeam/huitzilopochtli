#!/bin/sh
# Mirror score reports under Documents so confined browsers can open them.
set -e

SRC=/opt/.huitzilopochtli/report.html
[ -f "$SRC" ] || SRC=""
SRC_JSON=/opt/.huitzilopochtli/report.json

# Mirrors are written AS the user, never as root: a root cp or rm into this
# user-controlled dir would follow a planted symlink (report.json ->
# /etc/passwd, or Desktop -> /opt/.huitzilopochtli). Prefer runuser; fall back
# to su on minimal OpenRC/Alpine installs; skip if neither exists.
if command -v runuser >/dev/null 2>&1; then
    put_as() {  # stdin -> $2, written as user $1
        runuser -u "$1" -- sh -c 'umask 022; mkdir -p "${1%/*}" && cat > "$1"' sh "$2"
    }
    rm_as() {   # remove paths $2.. as user $1
        u="$1"; shift
        runuser -u "$u" -- rm -f -- "$@"
    }
elif command -v su >/dev/null 2>&1; then
    put_as() {
        su -s /bin/sh "$1" -c 'umask 022; mkdir -p "${1%/*}" && cat > "$1"' -- sh "$2"
    }
    rm_as() {
        u="$1"; shift
        su -s /bin/sh "$u" -c 'rm -f -- "$@"' -- sh "$@"
    }
else
    echo "sync-report: neither runuser nor su found; skipping report mirrors" >&2
    exit 0
fi

awk -F: '($3>=1000 && $3<60000 && $7 !~ /(nologin|false)$/) {print $1":"$6}' /etc/passwd |
while IFS=: read -r nakon_u nakon_h; do
    [ -d "$nakon_h" ] || continue
    if [ -n "$SRC" ]; then
        mirror="$nakon_h/Documents/huitzilopochtli"
        put_as "$nakon_u" "$mirror/report.html" < "$SRC" || true
        if [ -f "$SRC_JSON" ]; then
            put_as "$nakon_u" "$mirror/report.json" < "$SRC_JSON" || true
        fi
    fi
    # Remove stale report mirrors from the Desktop.
    rm_as "$nakon_u" "$nakon_h/Desktop/report.html" "$nakon_h/Desktop/report.json" 2>/dev/null || true
done

exit 0
