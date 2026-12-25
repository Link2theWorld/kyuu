# Changes lines of services in Compose files. They stay changed only if Compose then reads what the change is for, and
# everything else as before.
# $1 mark of the lines, $2 the changes "file|service|key|entry|which|cut or keep|new line|...", $3 what Compose reads
# after them: + or - and a pattern for "service|key|entry", $4 the last thing to do, then the command line of Compose
set -eu
umask 077
mark=$1 changes=$2 want=$3 last=$4
shift 4
work=$(mktemp -d)
files() { printf "%s\n" "$changes" | cut -d "|" -f 1 | sort -u; }
back() {
    n=0
    files | while IFS= read -r file; do
        n=$((n + 1))
        if [ -e "$work/$n" ]; then cat "$work/$n" > "$file"; fi
    done
}
# One line "service|key|entry" for each thing that Compose reads, without quotes. In front of it, "ro" is a mount
# that is read-only, and "local" a port for this host only.
flat() {
    awk '
        function put() {
            gsub(/["\047]/, "", entry)
            if (key == "volumes" && entry ~ /read_only: true|:([A-Za-z]+,)*ro(,|$)/) entry = "ro " entry
            if (key == "ports" && entry ~ /(host_ip: |- )127\.0\.0\.1/) entry = "local " entry
            if (length(entry)) print service "|" key "|" entry
            entry = ""
        }
        { match($0, /^ */); col = RLENGTH; text = substr($0, col + 1) }
        inside && length($0) == 0 { entry = entry "|"; next }
        col == 0 { put(); inside = $0 == "services:"; first = 0 }
        inside == 0 { print; next }
        col == 0 { next }
        first == 0 { first = col }
        col == first { put(); service = text; sub(/:$/, "", service); gsub(/["\047]/, "", service); wide = 0; next }
        wide == 0 { wide = col }
        col == wide && (text ~ /^- /) == 0 { put(); key = text; sub(/:.*/, "", key); entry = substr(text, length(key) + 3); item = 0; next }
        item == 0 { item = col }
        col == item { put(); entry = text; next }
        { entry = entry "|" text }
        END { put() }' "$1"
}
trap 'back; rm -rf "$work"; echo "Nothing was changed."' EXIT
trap 'exit 1' HUP INT TERM
# Compose reads a service with a profile only when the profile is on.
profiles=$("$@" config --profiles 2> "$work/said" | paste -sd , -)
if [ -n "$profiles" ]; then export COMPOSE_PROFILES="$profiles"; fi
"$@" config > "$work/before" 2> "$work/said" || { cat "$work/said"; exit 1; }
n=0
files | while IFS= read -r file; do
    n=$((n + 1))
    if grep -qF "# $mark" "$file"; then continue; fi
    changes=$changes awk -v file="$file" -v mark="# $mark" '
        function bare(s) { gsub(/^[ \t]*["\047]?|["\047]?[ \t]*$/, "", s); return s }
        # Writes the new lines for a place. The line that is there goes if this returns 1.
        function at(place,    i) {
            if ((place in cut) == 0) return 0
            for (i = 7; i <= size[place]; i++) print space new[place, i] " " mark end
            left--
            return cut[place]
        }
        BEGIN {
            n = split(ENVIRON["changes"], list, "\n")
            for (i = 1; i <= n; i++) {
                parts = split(list[i], part, "|")
                if ((part[1] == file) == 0) continue
                place = part[2] "|" part[3] "|" part[4] "|" part[5]
                cut[place] = part[6] == "cut"; size[place] = parts; left++
                for (k = 7; k <= parts; k++) new[place, k] = part[k]
            }
        }
        {
            end = sub(/\r$/, "") ? "\r" : ""
            match($0, /^ */); col = RLENGTH; space = substr($0, 1, col)
            body = substr($0, col + 1); sub(/[ \t]+#.*$/, "", body); sub(/[ \t]+$/, "", body)
            gone = 0
            if (length(body) == 0 || body ~ /^#/) { }
            else if (col == 0) { inside = body ~ /^services[ \t]*:$/; first = 0 }
            else if (inside == 0) { }
            else if (first == 0 || col <= first) { first = col; service = body; sub(/[ \t]*:.*$/, "", service); service = bare(service); wide = 0 }
            else {
                if (wide == 0) { wide = col; at(service "|||0") }
                if (col == wide && (body ~ /^-/) == 0) {
                    key = body; sub(/[ \t]*:.*$/, "", key); item = 0; split("", seen)
                    gone = at(service "|" key "||1")
                } else {
                    if (item == 0) { item = col; at(service "|" key "||0") }
                    if (key == "environment") {
                        list_item = sub(/^-[ \t]*/, "", body); body = bare(body); p = index(body, list_item ? "=" : ":")
                        if (p) body = bare(substr(body, 1, p - 1))
                    }
                    if (key == "environment" && col > item) { }
                    else gone = at(service "|" key "|" body "|" (++seen[body]))
                }
            }
            print (gone ? space mark ": " substr($0, col + 1) : $0) end
        }
        END { exit left > 0 }' "$file" > "$work/new" || { echo "$file has changed since the audit. Run kyuu audit again."; exit 1; }
    cat "$file" > "$work/$n"
    cat "$work/new" > "$file"
done
"$@" config > "$work/after" 2> "$work/said" || { cat "$work/said"; exit 1; }
flat "$work/before" > "$work/was"
flat "$work/after" > "$work/is"
changes=$changes want=$want awk '
    BEGIN {
        n = split(ENVIRON["changes"], list, "\n")
        for (i = 1; i <= n; i++) {
            parts = split(list[i], part, "|")
            ours[part[2] "|" part[3]] = 1
            for (k = 7; k <= parts && part[3] == ""; k++) { sub(/:.*/, "", part[k]); ours[part[2] "|" part[k]] = 1 }
        }
        wants = split(ENVIRON["want"], want, "\n")
    }
    { split($0, part, "|"); known = (part[1] "|" part[2]) in ours }
    FILENAME == ARGV[1] { if (known == 0) was[++before] = $0; next }
    known == 0 && ($0 == was[++now]) == 0 { other = 1 }
    { for (i = 1; i <= wants; i++) if ($0 ~ substr(want[i], 2)) found[i] = 1 }
    END {
        for (i = 1; i <= wants; i++) if ((substr(want[i], 1, 1) == "+") == ((i in found) == 0)) none = 1
        if (other || now < before) print "The containers would get other settings, too."
        else if (none) print "Another line decides about the same settings."
        exit (other || now < before || none)
    }' "$work/was" "$work/is"
sh -ec "$last" kyuu "$mark"
trap 'rm -rf "$work"' EXIT
files | while IFS= read -r file; do grep -HnF "# $mark" "$file"; done
