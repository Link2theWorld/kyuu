# Adds options for its servers to the settings of Caddy, or takes them out again. When Caddy does not accept them,
# everything stays as it was.
# $1 add or remove, $2 the Caddyfile, $3 the options
set -eu
umask 077
export LC_ALL=C # settings can have bytes that are no characters elsewhere
file=$2
work=$(mktemp -d)
trap 'rm -rf "$work"; echo "Nothing was changed."' EXIT
trap 'exit 1' HUP INT TERM
cat "$file" > "$work/old"
if [ "$1" = add ]; then systemctl reload caddy || { echo "Caddy does not accept its settings as they are."; exit 1; }; fi
# The options for all websites stand in a block without a name, before everything else.
KYUU_OPTIONS=$3 awk -v task="$1" -v ended="$(tail -c 1 "$work/old" | wc -l)" '
    function put(s) { out = out s "\n" }
    BEGIN { begin = "# kyuu-visitors begin"; end = "# kyuu-visitors end"; own = ENVIRON["KYUU_OPTIONS"] }
    { L[NR] = $0 }
    $0 == begin { from = NR }
    $0 == end { to = NR }
    first == 0 && $1 ~ /^[^#]/ { first = NR; if ($0 ~ /^[ \t]*[{][ \t\r]*(#.*)?$/) inside = 1 }
    END {
        if (task == "add" && from == 0) for (i = 1; i <= NR; i++) {
            if (i == first && inside == 0) put(begin "\n{\n" own "\n}\n" end)
            put(L[i])
            if (i == first && inside) put(begin "\n" own "\n" end)
        }
        else if (task == "remove" && from) {
            for (i = from + 1; i < to; i++) between = between L[i] "\n"
            if ((between == own "\n" || between == "{\n" own "\n}\n") == 0) exit 1
            for (i = 1; i <= NR; i++) if (i < from || i > to) put(L[i])
        }
        else for (i = 1; i <= NR; i++) put(L[i])
        if (ended + 0 == 0) out = substr(out, 1, length(out) - 1)
        printf "%s", out
    }' "$work/old" > "$work/new" || { echo "Somebody changed the lines of KYUU in $file. Take them out by hand."; exit 1; }
cat "$work/new" > "$file"
systemctl reload caddy || { cat "$work/old" > "$file"; echo "Caddy does not accept the options."; exit 1; }
trap 'rm -rf "$work"' EXIT
