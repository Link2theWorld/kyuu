# Brings back a Compose file and the .env and .gitignore files beside it.
# $1 where the earlier files are kept, $2 directory, $3 Compose file
set -eu
copies=$1 dir=$2 file=$3
[ -d "$copies" ] || exit 0
# Whoever can write to the directory can put a link to any file there at any time. So a file is opened, and what is
# open is checked and changed.
it=/proc/self/fd/3
take() {
    if [ -f "$1" ] && exec 3<"$1" && [ "$(readlink $it) $(stat -L -c %h $it)" = "$dir/$1 1" ]; then return 0; fi
    echo "$dir/$1 is a link, or a file with more than one name."
    return 1
}
cd "$dir"
trap 'echo "The earlier files are in $copies."' EXIT
for f in "$file" .env .gitignore; do if [ -e "$f" ] || [ -L "$f" ]; then take "$f"; fi; done
sha256sum -c "$copies/after" >/dev/null 2>&1 || { echo "The files in $dir have changed since, so nothing was undone."; exit 1; }
for f in "$file" .env .gitignore; do
    if [ -e "$copies/$f" ]; then
        take "$f"
        cat "$copies/$f" > $it
        chown "$(stat -c %u:%g "$copies/$f")" $it
        chmod "$(stat -c %a "$copies/$f")" $it
    else rm -f "$f"; fi
done
trap - EXIT
rm -r "$copies"
