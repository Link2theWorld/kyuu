# Turns a line of a file into a comment, and keeps a copy of the file as it was.
# $1 file, $2 line, $3 digest of the file when KYUU read it, $4 the copy, $5 shell that runs the file, or nothing,
# $6 attributes of chattr that keep the file as it is, or nothing
set -eu
umask 077
file=$1 line=$2 name=./${1##*/} shell=$5
stop() { echo "$1"; exit 1; }
if [ -L "$file" ]; then stop "$file is a link. Take line $line out of it by hand."; fi
# Whoever can write to a directory above can put a link in its place. From here on the shell stays in this one.
cd -P "${file%/*}"
[ "$PWD" = "${file%/*}" ] && [ -f "$name" ] || stop "$file has moved since. Run kyuu forensics capture again."
if sed -n "${line}p" "$name" | grep -q "^#kyuu "; then exit 0; fi
digest() { sha256sum | cut -d " " -f 1; }
# Another fix can have commented out a line of the same file.
[ "$(digest < "$name")" = "$3" ] || [ "$(sed "s/^#kyuu //" "$name" | digest)" = "$3" ] ||
    stop "$file has changed since. Run kyuu forensics capture again."
by_hand() { stop "Line $line of $file belongs together with others. Take it out by hand."; }
reads() { [ -z "$shell" ] || "$shell" -n 2>/dev/null; }
if sed -n "$((line > 1 ? line - 1 : 1)),${line}p" "$name" | grep -q "\\\\\$"; then by_hand; fi
if reads < "$name"; then sed "${line}s/^/#kyuu /" "$name" | reads || by_hand; fi
[ -e "$4" ] || cp -p "$name" "$4"
[ -z "$6" ] || chattr "-$6" "$name"
sed -i "${line}s/^/#kyuu /" "$name"
