# Adds a rule to websites of nginx or Caddy that refuses a file.
# $1 docker or podman, $2 container, both empty when the web server runs on the host, $3 web server, $4 its settings,
# $5 rule, then "line:file" of each website, by file and line: the rule goes below that line
set -eu
umask 077
engine=$1 box=$2 exe=$3 conf=$4 rule=$5
shift 5
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
# Caddy checks its settings by loading them. It keeps the old ones when it does not accept them.
check() {
    if [ "${exe##*/}" = nginx ]; then web -t -q -c "$conf"
    elif [ -n "$box" ]; then web reload --config "$conf" --adapter caddyfile 2>/dev/null
    else systemctl reload caddy; fi
}
check || { echo "The web server does not accept its settings as they are, so nothing was changed."; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
last="" n=0 lines=$(printf "%s\n" "$rule" | wc -l)
for at; do
    file=${at#*:} line=${at%%:*}
    [ "$file" = "$last" ] || n=0 last=$file
    line=$((line + n))
    sed -n "${line}p" "$file" | grep -q "{[[:space:]]*\(#.*\)\?\$" || {
        echo "Line $line of $file does not begin a website any more. Run kyuu audit again."
        exit 1
    }
    n=$((n + lines))
    if [ "$(sed -n "$((line + 1)),$((line + lines))p" "$file")" = "$rule" ]; then continue; fi
    KYUU_RULE=$rule awk -v n="$line" "{ print } NR == n { print ENVIRON[\"KYUU_RULE\"] }" "$file" > "$work/new"
    cat "$work/new" > "$file"
done
check || {
    for at; do grep -vxF "$rule" "${at#*:}" > "$work/new"; cat "$work/new" > "${at#*:}"; done
    echo "The web server does not accept the rule, so nothing was changed."
    exit 1
}
if [ "${exe##*/}" = nginx ]; then web -s reload -c "$conf"; fi
