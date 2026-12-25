# Moves passwords from a Compose file to the .env file beside it. The values stay the same and are not shown.
# $1 where the earlier files are kept, $2 directory, $3 repository, $4 Compose file, $5 "line:name" of each password,
# $6 group that reads the .env file, then the Compose files of the project
set -eu
umask 077
export LC_ALL=C # files can have bytes that are no characters elsewhere
copies=$1 dir=$2 repo=$3 file=$4 places=$5 group=$6
shift 6
for f; do set -- "$@" -f "$f"; shift; done
# Versions 2.21 to 2.38 of docker compose run git for a file that another one includes, and git runs what .env names. They
# also write what they fetch where .env says. So nothing is fetched here, and there is no program to run.
settings() {
    PATH=/dev/null COMPOSE_EXPERIMENTAL_GIT_REMOTE=false COMPOSE_EXPERIMENTAL_OCI_REMOTE=false \
        "$(command -v docker)" compose --project-directory "$dir" "$@" config 2>/dev/null
}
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
: > "$work/left"
awk -v places="$places" -v ended="$(tail -c 1 "$work/$file" | wc -l)" -v env="$work/.env" -v add="$work/add" -v left="$work/left" -v SQ="'" '
    # Returns where the value of a variable or an option begins in a line, or 0. inside is set on a command line, where
    # the value is one word, and q is the quote that ends it elsewhere.
    function find(i, key,   line, from, p, before) {
        line = L[i]; inside = 1; q = ""; from = 1; p = 0
        if (key in option) {
            # Other programs have options of the same name.
            if (match(line, /(mysql|mariadb|mongo|redis|valkey|keydb)[a-z-]*/)) from = RSTART
            while (match(substr(line, from), option[key])) {
                from += RSTART + RLENGTH - 1
                if (substr(line, from) ~ /^[^\r$]|^[$][^{]|^[$][{][A-Za-z0-9_]+:?-/) return from
                if (substr(line, from) ~ /^[$]/) p = from # moved before
            }
            if (p) return p
            if (L[i - 1] ~ ("(-a|-p|--pass|--password|--requirepass)[\"" SQ ", \t\r]*$") && match(line, "^[ \t]*(-[ \t]+)?[\"" SQ "]?")) return RLENGTH + 1
            return 0
        }
        p = index(line, key)
        before = substr(line, 1, p - 1); p += length(key)
        if (p == length(key) || before ~ /[A-Za-z0-9_-]$/ || (substr(line, p) ~ ("^[\"" SQ "]?[ \t]*[:=]")) == 0) return 0
        inside = (before ~ ("^[ \t]*(-[ \t]+)?(export[ \t]+)?[\"" SQ "]?$")) == 0
        if (match(before, "[\"" SQ "]$")) q = substr(before, RSTART)
        if (q && substr(line, p, 1) == q) { p++; q = "" }
        while (substr(line, p, 1) ~ /[ \t]/) p++
        if (substr(line, p, 1) == ":") {
            p++
            while (substr(line, p, 1) ~ /[ \t]/) p++
            q = substr(line, p, 1)
            if (q == "\"" || q == SQ) p++; else q = ""
        } else p++
        return p
    }
    # Returns the ${NAME:-default} that has the password in a value.
    function fallback(value,   s) {
        if (value ~ /^\$\{[A-Za-z_][A-Za-z0-9_]*:?-[^{}$]+\}$/) return value
        if (match(value, /:\$\{[A-Za-z_][A-Za-z0-9_]*:?-[^{}$]+\}@/)) return substr(value, RSTART + 1, RLENGTH - 2)
        if (match(tolower(value), /(password|passwd|pwd)=\$\{[a-z_][a-z0-9_]*:?-[^{}$]+\}/) == 0) return ""
        s = substr(value, RSTART, RLENGTH)
        return substr(s, index(s, "=") + 1)
    }
    # The default goes to .env, unless the variable has a value there already.
    function settle(i, d,   name, text, e, n, rest) {
        name = substr(d, 3); sub(/:?-.*/, "", name)
        text = substr(d, index(d, "-") + 1); text = substr(text, 1, length(text) - 1)
        if (index(text, SQ) || q == "\"" && index(text, "\\")) { bad = i; return }
        if ((name in held) == 0 || (name in empty) && index(d, ":-")) {
            print name "=" SQ text SQ > add
            held[name] = 1; has[name] = text; delete empty[name]
        }
        if ((name in has) && has[name] == text) { moved[text] = name; was[text] = text }
        for (n = 1; n <= NR; n++) {
            rest = L[n]; L[n] = ""
            while (e = index(rest, d)) {
                L[n] = L[n] substr(rest, 1, e - 1) (e > 1 && substr(rest, e - 1, 1) == "$" ? d : "${" name "}") # "$$" is one for the container
                rest = substr(rest, e + length(d))
            }
            L[n] = L[n] rest
        }
        changed = 1
    }
    function move(i, key, p, turn,   line, cr, value, text, e, d, first, n) {
        line = L[i]; cr = ""
        if (sub(/\r$/, "", line)) cr = "\r"
        value = substr(line, p)
        if (inside) sub("[][\"" SQ " ,\t].*$", "", value)
        else if (q) {
            e = index(value, q)
            if (e == 0 || substr(value, e + 1, 1) == q) { bad = i; return }
            value = substr(value, 1, e - 1)
        } else { sub(/[ \t]+#.*$/, "", value); sub(/[ \t]+$/, "", value) }
        if (value ~ /^\$\{[A-Za-z0-9_]+\}$|:\$\{[A-Za-z0-9_]+\}@/ || tolower(value) ~ /(password|passwd|pwd)=\$\{[a-z0-9_]+\}/) return
        d = fallback(value)
        if ((turn == (d ? 0 : inside + 1)) == 0) return
        if (d) { settle(i, d); return }
        text = value
        gsub(/\$\$/, "\001", value)
        if (value == "" || index(value, "$") || index(value, SQ) || q == "\"" && index(value, "\\")) { bad = i; return }
        gsub(/\001/, "$", value)
        if ((value in moved) == 0) {
            if (key in usual) key = usual[key]
            if ((key ~ /^[A-Za-z_][A-Za-z0-9_]*$/) == 0) { gsub(/[^A-Za-z0-9]+/, "_", key); sub(/^[_0-9]+/, "", key); key = toupper(key) }
            first = key
            for (n = 2; (key in held) && ((key in has) && has[key] == value) == 0; n++) key = first "_" n
            if ((key in held) == 0) print key "=" SQ value SQ > add
            held[key] = 1; has[key] = value; moved[value] = key; was[value] = text
        }
        L[i] = substr(line, 1, p - 1) "${" moved[value] "}" substr(line, p + length(text)) cr
        changed = 1
    }
    BEGIN {
        option["requirepass"] = "--requirepass[][\"" SQ " ,\t=]+"
        option["--pass"] = "[][\"" SQ " ,\t](-a|--pass)[][\"" SQ " ,\t]+"
        option["--password"] = "--password[][\"" SQ " ,\t=]+|[][\"" SQ " ,\t]-p[][\"" SQ " ,\t]*"
        usual["requirepass"] = "REDIS_PASSWORD"; usual["--pass"] = "REDIS_PASSWORD"; usual["--password"] = "DB_PASSWORD"
        while ((getline l < env) > 0) {
            sub(/\r$/, "", l); sub(/^[ \t]*(export[ \t]+)?/, "", l)
            if (match(l, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) == 0) continue
            k = substr(l, 1, RLENGTH - 1); sub(/[ \t]+$/, "", k); held[k] = 1
            v = substr(l, RLENGTH + 1)
            delete empty[k]
            if (v ~ ("^(\"\"|" SQ SQ ")?[ \t]*(#.*)?$")) empty[k] = 1
            else if (v ~ /^[A-Za-z0-9_.-]+$/) has[k] = v
            else if (v ~ ("^" SQ "[^" SQ "]*" SQ "$")) has[k] = substr(v, 2, length(v) - 2)
        }
    }
    { L[NR] = $0 }
    END {
        # Defaults come first, they have a name. Command lines come last, so that the password gets the name that it has
        # as a variable.
        n = split(places, list, " ")
        for (turn = 0; turn <= 2; turn++) for (k = 1; k <= n && bad == 0; k++) {
            c = index(list[k], ":"); i = substr(list[k], 1, c - 1) + 0; key = substr(list[k], c + 1)
            p = find(i, key)
            if (p == 0) bad = i; else move(i, key, p, turn)
        }
        if (bad) { print "Line " bad " has changed since the audit, or its value is written in a way that this command does not know."; exit 1 }
        for (i = 1; i <= NR; i++) {
            if (i < NR || ended + 0) print L[i]; else printf "%s", L[i]
            for (v in was) {
                # A short word can be there for another reason, and so can the value of another variable.
                if (length(was[v]) < 8 || was[v] ~ /^[a-z]*$/ || (p = index(L[i], was[v])) == 0) continue
                if (substr(L[i], 1, p - 1) ~ ("^[ \t]*(-[ \t]+)?[\"" SQ "]?[A-Za-z0-9_.-]+[\"" SQ "]?[ \t]*[:=][ \t]*[\"" SQ "]?$") && substr(L[i], p + length(was[v])) ~ ("^[\"" SQ "]?[ \t\r]*(#.*)?$")) continue
                print i, moved[v] > left
                break
            }
        }
        exit changed ? 0 : 3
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
if [ -e "$work/add" ]; then
    if [ -n "$(tail -c 1 $it)" ]; then echo >> $it; fi
    cat "$work/add" >> $it
fi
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
while read -r line name; do
    echo "Line $line of $file has the value of $name too. Write \${$name} there before you commit the file."
done < "$work/left"
rm -f "$work/new" "$work/add" "$work/left" "$work/before" "$work/now"
for f in "$file" .env .gitignore; do if [ -e "$f" ]; then sha256sum "$f"; fi; done > "$work/after"
trap - EXIT
rm -rf "$copies"
mv "$work" "$copies"
