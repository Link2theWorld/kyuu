# Adds a file with settings to nginx, or takes it out again. When nginx does not accept a new file, everything stays as
# it was.
# $1 add or remove, $2 docker or podman, $3 container, both empty when nginx runs on the host, $4 nginx, $5 its
# settings, $6 the file, $7 its content, $8 a certificate to make for it, or empty
set -eu
umask 022
engine=$2 box=$3 exe=$4 conf=$5 file=$6 content=$7 cert=$8
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
drop() { rm -f "$file" ${cert:+"$cert"}; }
if [ "$1" = remove ]; then
    drop
    web -t -q -c "$conf"
else
    web -t -q -c "$conf" || { echo "nginx does not accept its settings as they are, so nothing was changed."; exit 1; }
    [ -z "$cert" ] || [ -s "$cert" ] || (
        umask 077
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=default.invalid -keyout "$work/key" -out "$work/cert" 2>/dev/null
        cat "$work/key" "$work/cert" > "$cert"
    )
    printf "%s" "$content" > "$file"
    web -t -q -c "$conf" || { drop; echo "nginx does not accept the new file, so it was removed again."; exit 1; }
fi
web -s reload -c "$conf"
