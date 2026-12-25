# Moves files to where only root can open them.
# For each file: the digest it had when KYUU read it, its path, and its new path
set -eu
while [ $# -gt 0 ]; do
    digest=$1 file=$2 name=./${2##*/} kept=$3
    shift 3
    if [ -e "$file" ] || [ -L "$file" ]; then
        # Whoever can write to a directory above can put a link in its place. From here on the shell stays in this one.
        cd -P "${file%/*}"
        [ "$PWD" = "${file%/*}" ] && [ -f "$name" ] && [ "$(sha256sum < "$name" | cut -d " " -f 1)" = "$digest" ] || {
            echo "$file has changed since. Run kyuu forensics capture again."
            exit 1
        }
        chattr -ia "$name" 2>/dev/null || true
        mv -f -T "$name" "$kept"
    else
        echo "$file is gone."
    fi
done
