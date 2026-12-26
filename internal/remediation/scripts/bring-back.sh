# Puts files back that take-away.sh moved.
# For each file: its path, where it is now, and the attributes that chattr gives it again, or nothing
set -eu
while [ $# -gt 0 ]; do
    file=$1 kept=$2 attributes=$3
    shift 3
    if [ -e "$kept" ]; then
        if [ -e "$file" ] || [ -L "$file" ]; then echo "There is another $file now."; exit 1; fi
        cd -P "${file%/*}"
        [ "$PWD" = "${file%/*}" ] || { echo "The way to $file leads through a link now."; exit 1; }
        mv -T "$kept" "./${file##*/}"
        [ -z "$attributes" ] || chattr "+$attributes" "./${file##*/}"
    fi
done
