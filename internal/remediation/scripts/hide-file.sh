# Adds a rule to websites of nginx or Caddy that refuses a file.
# $1 docker or podman, $2 container, both empty when the web server runs on the host, $3 web server, $4 its settings,
# $5 rule, then "lines:file" of each settings file: the rule goes below these lines, each of which begins a website
set -eu
umask 077
export LC_ALL=C # settings can have bytes that are no characters elsewhere
engine=$1 box=$2 exe=$3 conf=$4 rule=$5
shift 5
web() { if [ -n "$box" ]; then "$engine" exec "$box" "$exe" "$@"; else "$exe" "$@"; fi; }
# Caddy checks its settings by loading them. It keeps the old ones when it does not accept them.
check() {
    if [ "${exe##*/}" = nginx ]; then web -t -q -c "$conf"
    elif [ -n "$box" ]; then web reload --config "$conf" --adapter caddyfile 2>/dev/null
    else systemctl reload caddy; fi
}
# The settings of a container can be in the directory of an account, which can put a link to any file there at any time.
# So a file is opened, and what is open is checked and changed.
it=/proc/self/fd/3
take() {
    if [ -f "$1" ] && exec 3<"$1" && [ "$(readlink $it) $(stat -L -c %h $it)" = "$1 1" ]; then return 0; fi
    echo "$1 is a link, or a file with more than one name."
    return 1
}
put() { for p in "$work"/*.path; do take "$(cat "$p")" && cat "${p%path}$1" > $it || return 1; done; }
work=$(mktemp -d)
trap 'rm -rf "$work"; echo "Nothing was changed."' EXIT
trap 'exit 1' HUP INT TERM
check || { echo "The web server does not accept its settings as they are."; exit 1; }
n=0 seen=
for at; do
    n=$((n + 1)) file=${at#*:}
    take "$file"
    # Each file is worked out from what it is now, so the last of two results for one file would win.
    id=$(stat -L -c %d:%i $it)
    case "$seen " in *" $id "*) echo "$file is named twice."; exit 1 ;; esac
    seen="$seen $id"
    printf %s "$file" > "$work/$n.path"
    cat $it > "$work/$n.old"
    KYUU_RULE=$rule awk -v at="${at%%:*}" -v ended="$(tail -c 1 "$work/$n.old" | wc -l)" '
        { L[NR] = $0 }
        END {
            sites = split(at, begins, ","); lines = split(ENVIRON["KYUU_RULE"], R, "\n")
            for (k = 1; k <= sites; k++) {
                i = begins[k] + shift
                if (match(L[i], /[{][ \t\r]*(#.*)?$/) == 0) { print i; exit 1 }
                there = 0
                for (j = 1; j <= lines; j++) if (L[i + j] == R[j]) there++
                if (there == lines) shift += lines; else add[i] = 1
            }
            for (i = 1; i < NR; i++) { print L[i]; if (i in add) for (j = 1; j <= lines; j++) print R[j] }
            if (ended + 0) print L[NR]; else printf "%s", L[NR]
        }' "$work/$n.old" > "$work/$n.new" || {
        echo "Line $(cat "$work/$n.new") of $file does not begin a website any more. Run kyuu audit again."
        exit 1
    }
done
trap 'if put old; then rm -rf "$work"; echo "Nothing was changed."; else echo "The earlier settings are in $work."; fi' EXIT
put new
check || { echo "The web server does not accept the rule."; exit 1; }
trap 'rm -rf "$work"' EXIT
if [ "${exe##*/}" = nginx ]; then web -s reload -c "$conf"; fi
