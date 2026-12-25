# Moves passwords from a Compose file to the .env file beside it. The values stay the same and are not shown.
# $1 where the earlier files are kept, $2 directory, $3 repository, $4 Compose file, $5 "line:name" of each password,
# $6 group that reads the .env file, then the Compose files of the project
set -eu
umask 077
copies=$1 dir=$2 repo=$3 file=$4 places=$5 group=$6
shift 6
for f; do set -- "$@" -f "$f"; shift; done
settings() { docker compose --project-directory "$dir" "$@" config 2>/dev/null; }
# Whoever can write to the directory can put a link to any file there at any time. So a file is opened, and what is
# open is checked and changed.
it=/proc/self/fd/3
take() {
    if [ -f "$1" ] && exec 3<"$1" && [ "$(readlink $it) $(stat -L -c %h $it)" = "$dir/$1 1" ]; then return 0; fi
    echo "$dir/$1 is a link, or a file with more than one name."
    return 1
}
make() { (set -C; : > "$1"); take "$1"; chown "$(stat -c %u:%g "$work/$file")" $it; }
cd "$dir"
work=$copies.new
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"; echo "Nothing was changed."' EXIT
trap 'exit 1' HUP INT TERM
for f in "$file" .env .gitignore; do
    if [ -e "$f" ] || [ -L "$f" ]; then take "$f"; cp -p $it "$work/$f"; fi
done
status=0
awk -v places="$places" -v env="$work/.env" -v add="$work/add" -v SQ="'" '
    BEGIN {
        n = split(places, list, " ")
        for (i = 1; i <= n; i++) { c = index(list[i], ":"); name[substr(list[i], 1, c - 1)] = substr(list[i], c + 1) }
        while ((getline l < env) > 0) {
            sub(/\r$/, "", l); sub(/^[ \t]*(export[ \t]+)?/, "", l)
            if (match(l, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) == 0) continue
            k = substr(l, 1, RLENGTH - 1); sub(/[ \t]+$/, "", k); held[k] = 1
            v = substr(l, RLENGTH + 1)
            if (v ~ /^[A-Za-z0-9_.-]+$/) has[k] = v
            else if (v ~ ("^" SQ "[^" SQ "]*" SQ "$")) has[k] = substr(v, 2, length(v) - 2)
        }
    }
    NR in name {
        line = $0; cr = ""; q = ""; key = name[NR]
        if (sub(/\r$/, "", line)) cr = "\r"
        if (key == "requirepass") {
            key = "REDIS_PASSWORD"
            p = index(line, "--requirepass"); p = p ? p + 13 : index(line, "-") + 1
            while (index("\"" SQ " ,=\t", substr(line, p, 1)) > 0 && p <= length(line)) p++
            value = substr(line, p); sub("[]\"" SQ " ,\t].*$", "", value)
        } else {
            p = index(line, key)
            if (p > 1 && index("\"" SQ, substr(line, p - 1, 1)) > 0) q = substr(line, p - 1, 1)
            p += length(key)
            if (q && substr(line, p, 1) == q) { p++; q = "" }
            while (substr(line, p, 1) ~ /[ \t]/) p++
            if (substr(line, p, 1) == ":") {
                p++
                while (substr(line, p, 1) ~ /[ \t]/) p++
                q = substr(line, p, 1)
                if (q == "\"" || q == SQ) p++; else q = ""
            } else p++
            value = substr(line, p)
            if (q) {
                e = index(value, q)
                if (e == 0 || substr(value, e + 1, 1) == q) { bad = NR; exit }
                value = substr(value, 1, e - 1)
            } else { sub(/[ \t]+#.*$/, "", value); sub(/[ \t]+$/, "", value) }
        }
        rest = substr(line, p + length(value))
        if (value ~ /^\$\{[A-Za-z0-9_]+\}$/) { print; next }
        gsub(/\$\$/, "\001", value)
        if (value == "" || index(value, "$") || index(value, SQ) || q == "\"" && index(value, "\\")) { bad = NR; exit }
        gsub(/\001/, "$", value)
        if ((value in moved) == 0) {
            if ((key ~ /^[A-Za-z_][A-Za-z0-9_]*$/) == 0) { gsub(/[^A-Za-z0-9]+/, "_", key); sub(/^[_0-9]+/, "", key); key = toupper(key) }
            first = key
            for (i = 2; (key in held) && ((key in has) && has[key] == value) == 0; i++) key = first "_" i
            if ((key in held) == 0) print key "=" SQ value SQ > add
            held[key] = 1; has[key] = value; moved[value] = key
        }
        print substr(line, 1, p - 1) "${" moved[value] "}" rest cr
        changed = 1
        next
    }
    { print }
    END {
        if (bad) print "The value on line " bad " is written in a way that this command does not know."
        exit bad ? 1 : (changed ? 0 : 3)
    }' "$work/$file" > "$work/new" || status=$?
if [ "$status" = 3 ]; then trap - EXIT; rm -rf "$work"; exit 0; fi
if [ "$status" -gt 0 ]; then tail -n 1 "$work/new"; exit 1; fi
settings "$@" > "$work/before" || { echo "docker compose cannot read $dir/$file."; exit 1; }
back() {
    for f in "$file" .env .gitignore; do
        if [ -e "$work/$f" ]; then
            take "$f" && cat "$work/$f" > $it && chown "$(stat -c %u:%g "$work/$f")" $it && chmod "$(stat -c %a "$work/$f")" $it || return 1
        else rm -f "$f"; fi
    done
}
trap 'if back; then rm -rf "$work"; echo "Nothing was changed."; else echo "The earlier files are in $work."; fi' EXIT
# The Compose file is the last to change: whatever stops this in between, no name is without its value.
if [ -e "$work/.env" ]; then take .env; mode=$(stat -L -c %a $it); else make .env; mode=4; fi
case "$mode" in *[4567]) if [ -n "$group" ]; then chgrp "$group" $it; chmod g+r $it; fi ;; esac
chmod o= $it
if [ -n "$(tail -c 1 $it)" ]; then echo >> $it; fi
if [ -e "$work/add" ]; then cat "$work/add" >> $it; fi
grep -Eqsx "/?\.env\*?|\*\.env" .gitignore || grep -Eqsx "(\*\*/)?\.env\*?|\*\.env" "$repo/.gitignore" || {
    if [ -e "$work/.gitignore" ]; then take .gitignore; else make .gitignore; chmod 644 $it; fi
    if [ -n "$(tail -c 1 $it)" ]; then echo >> $it; fi
    echo /.env >> $it
}
take "$file"
cat "$work/new" > $it
settings "$@" > "$work/now"
# A container that gets all of .env through env_file gets the new names as well. Nothing else may differ.
awk -v add="$work/add" '
    BEGIN { while ((getline l < add) > 0) { sub(/=.*/, "", l); new[l ":"] = 1 } }
    NR == FNR { was[++n] = $0; next }
    $0 == was[i + 1] { i++; next }
    $1 in new { next }
    { bad = 1; exit }
    END { exit bad || i < n }' "$work/before" "$work/now" || { echo "The containers would get other settings."; exit 1; }
rm -f "$work/new" "$work/add" "$work/before" "$work/now"
for f in "$file" .env .gitignore; do if [ -e "$f" ]; then sha256sum "$f"; fi; done > "$work/after"
trap - EXIT
rm -rf "$copies"
mv "$work" "$copies"
