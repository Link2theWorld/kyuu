# Puts files back that take-away.sh moved.
# For each file: its path, and where it is now
set -eu
while [ $# -gt 0 ]; do
    file=$1 kept=$2
    shift 2
    if [ -e "$kept" ]; then
        if [ -e "$file" ] || [ -L "$file" ]; then echo "There is another $file now."; exit 1; fi
        cd -P "${file%/*}"
        [ "$PWD" = "${file%/*}" ] || { echo "The way to $file leads through a link now."; exit 1; }
        mv -T "$kept" "./${file##*/}"
    fi
done
