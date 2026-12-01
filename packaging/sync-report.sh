#!/bin/sh
# huitzilopochtli sync-report.sh -- mirrors /opt/.huitzilopochtli/report.html +
# report.json to $HOME/Documents/huitzilopochtli/ for every real user, and removes
# the legacy $HOME/Desktop copies. The Desktop stays forensics-file + shortcuts;
# snap-confined browsers see only plain `home` paths, never /opt. Run at the end of
# every honor grade (agent/__main__.py::_sync_desktop_copies) and as first-snapshot/
# fallback by the service's ExecStartPost (hence that unit's ProtectHome off).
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
    # Legacy pre-Documents copies (shortcuts point at Documents now). Only
    # these two files are ever removed -- the Desktop belongs to the box.
    rm_as "$nakon_u" "$nakon_h/Desktop/report.html" "$nakon_h/Desktop/report.json" 2>/dev/null || true
done

exit 0
