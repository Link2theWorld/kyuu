# Brings back a Compose file and the .env and .gitignore files beside it.
# $1 where the earlier files are kept, $2 directory, $3 Compose file
set -eu
copies=$1 dir=$2 file=$3
[ -d "$copies" ] || exit 0
cd "$dir"
sha256sum -c --status "$copies/after" || {
    echo "The files in $dir have changed since, so nothing was undone. The earlier files are in $copies."
    exit 1
}
for f in "$file" .env .gitignore; do if [ -e "$copies/$f" ]; then cp -p "$copies/$f" "$f"; else rm -f "$f"; fi; done
rm -r "$copies"
