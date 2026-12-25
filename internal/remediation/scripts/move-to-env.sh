# Moves passwords from a Compose file to the .env file beside it. The values stay the same and are not shown.
# $1 where the earlier files are kept, $2 directory, $3 repository, $4 Compose file, $5 "line:name" of each password,
# $6 group that reads the .env file, then the Compose files of the project
set -eu
umask 077
copies=$1 dir=$2 repo=$3 file=$4 places=$5 group=$6
shift 6
for f; do set -- "$@" -f "$f"; shift; done
settings() { docker compose --project-directory "$dir" "$@" config 2>/dev/null; }
cd "$dir"
work=$copies.new
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
status=0
awk -v places="$places" -v add="$work/add" -v SQ="'" '
    BEGIN {
        n = split(places, list, " ")
        for (i = 1; i <= n; i++) { c = index(list[i], ":"); name[substr(list[i], 1, c - 1)] = substr(list[i], c + 1) }
        while ((getline l < ".env") > 0) {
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
    }' "$file" > "$work/new" || status=$?
if [ "$status" = 3 ]; then exit 0; fi
if [ "$status" -gt 0 ]; then tail -n 1 "$work/new"; exit 1; fi
settings "$@" > "$work/before" || { echo "docker compose cannot read $dir/$file. Nothing was changed."; exit 1; }
for f in "$file" .env .gitignore; do if [ -e "$f" ]; then cp -p "$f" "$work/$f"; fi; done
back() { for f in "$file" .env .gitignore; do if [ -e "$work/$f" ]; then cp -p "$work/$f" "$f"; else rm -f "$f"; fi; done; }
trap 'back; rm -rf "$work"; echo "Nothing was changed."' EXIT
# The Compose file is the last to change: whatever stops this in between, no name is without its value.
if [ -e .env ]; then open=$(find -L .env -perm -004); else open=yes; touch .env; chown --reference="$file" .env; fi
if [ -n "$group" ] && [ -n "$open" ]; then chgrp "$group" .env; chmod g+r .env; fi
chmod o= .env
if [ -n "$(tail -c 1 .env)" ]; then echo >> .env; fi
if [ -e "$work/add" ]; then cat "$work/add" >> .env; fi
grep -Eqsx "/?\.env\*?|\*\.env" .gitignore || grep -Eqsx "(\*\*/)?\.env\*?|\*\.env" "$repo/.gitignore" || {
    [ -e .gitignore ] || { touch .gitignore; chown --reference="$file" .gitignore; chmod 644 .gitignore; }
    if [ -n "$(tail -c 1 .gitignore)" ]; then echo >> .gitignore; fi
    echo /.env >> .gitignore
}
cat "$work/new" > "$file"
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
