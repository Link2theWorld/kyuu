# Takes the rule out again that refuses a file.
# $1 docker or podman, $2 container, both empty when the web server runs on the host, $3 web server, $4 its settings,
# $5 rule, then "line:file" of each website
set -eu
umask 077
engine=$1 box=$2 exe=$3 conf=$4 rule=$5
shift 5
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for at; do
    file=${at#*:}
    if grep -qxF "$rule" "$file"; then grep -vxF "$rule" "$file" > "$work/new"; cat "$work/new" > "$file"; fi
done
if [ "${exe##*/}" = nginx ]; then
    web -t -q -c "$conf"
    web -s reload -c "$conf"
elif [ -n "$box" ]; then
    web reload --config "$conf" --adapter caddyfile 2>/dev/null
else
    systemctl reload caddy
fi
