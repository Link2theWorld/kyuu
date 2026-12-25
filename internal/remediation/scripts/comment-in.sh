# Takes back what comment-out.sh did.
# $1 file, $2 line, $3 attributes that chattr gives the file again, or nothing
set -eu
file=$1 line=$2 name=./${1##*/}
# Whoever can write to a directory above can put a link in its place. From here on the shell stays in this one.
cd -P "${file%/*}"
if [ -L "$name" ]; then echo "$file is a link now."; exit 1; fi
[ "$PWD" = "${file%/*}" ] || { echo "The way to $file leads through a link now."; exit 1; }
if sed -n "${line}p" "$name" | grep -q "^#kyuu "; then
    sed -i "${line}s/^#kyuu //" "$name"
    [ -z "$3" ] || chattr "+$3" "$name"
fi
