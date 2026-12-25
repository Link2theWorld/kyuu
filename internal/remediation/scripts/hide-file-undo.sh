# Takes the rule out again that refuses a file.
# $1 docker or podman, $2 container, both empty when the web server runs on the host, $3 web server, $4 its settings,
# $5 rule, then "lines:file" of each settings file
set -eu
umask 077
export LC_ALL=C # settings can have bytes that are no characters elsewhere
engine=$1 box=$2 exe=$3 conf=$4 rule=$5
shift 5
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
it=/proc/self/fd/3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for at; do
    file=${at#*:}
    # The account that owns the directory can have put a link to another file there.
    [ -f "$file" ] && exec 3<"$file" && [ "$(readlink $it) $(stat -L -c %h $it)" = "$file 1" ] || {
        echo "$file is a link, or a file with more than one name."
        exit 1
    }
    if grep -qaxF "$rule" $it; then
        grep -avxF "$rule" $it > "$work/new"
        # grep gives the last line an end, also when it had none.
        if [ -n "$(tail -c 1 $it)" ]; then size=$(($(stat -c %s "$work/new") - 1)); else size=$(stat -c %s "$work/new"); fi
        head -c "$size" "$work/new" > $it
    fi
done
if [ "${exe##*/}" = nginx ]; then
    web -t -q -c "$conf"
    web -s reload -c "$conf"
elif [ -n "$box" ]; then
    web reload --config "$conf" --adapter caddyfile 2>/dev/null
else
    systemctl reload caddy
fi
