# Changes the lines in the settings of nginx that ask for its version, or changes them back.
# $1 change or undo, $2 docker or podman, $3 container, both empty when nginx runs on the host, $4 nginx, $5 its
# settings, then "line:value:file" of each line
set -eu
umask 077
mode=$1 engine=$2 box=$3 exe=$4 conf=$5
shift 5
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
undo() {
    for at; do
        file=${at#*:*:}
        sed "s/off; # KYUU: was \([a-z]*\)/\1;/" "$file" > "$work/new"
        cat "$work/new" > "$file"
    done
}
if [ "$mode" = undo ]; then
    undo "$@"
    web -t -q -c "$conf"
else
    web -t -q -c "$conf" || { echo "nginx does not accept its settings as they are, so nothing was changed."; exit 1; }
    for at; do
        file=${at#*:*:} line=${at%%:*} value=${at#*:}
        value=${value%%:*}
        if sed -n "${line}p" "$file" | grep -q "off; # KYUU: was $value"; then continue; fi
        sed -n "${line}p" "$file" | grep -q "server_tokens[[:space:]]*$value;[[:space:]]*\(#.*\)*$" || {
            undo "$@"
            echo "Line $line of $file says something else by now. Run kyuu audit again."
            exit 1
        }
        sed "${line}s/$value;/off; # KYUU: was $value/" "$file" > "$work/new"
        cat "$work/new" > "$file"
    done
    web -t -q -c "$conf" || { undo "$@"; echo "nginx does not accept the change, so it was taken back."; exit 1; }
fi
web -s reload -c "$conf"
