# $1 mark, $2 file, $3 Compose file, $4 the old key when the database is encrypted with it
if grep -qsx "# $1" "$2"; then exit; fi
[ -e "$2" ] || { umask 077; echo "# $1 file" > "$2"; chown --reference="$3" "$2"; }
if [ -n "$(tail -c 1 "$2")" ]; then echo >> "$2"; fi
mode=$(stat -L -c %a "$2")
# What others can read is no place for a key.
case $mode in *[1-7]) echo "# $1 mode $mode" >> "$2"; chmod o= "$2" ;; esac
sed -i -E --follow-symlinks "s/^( *(export +)?LITELLM_MASTER_KEY *=)/# $1: \1/" "$2"
key=sk-$(od -An -tx1 -N24 /dev/urandom | tr -d " \n")
printf "# %s\n%s\n" "$1" "LITELLM_MASTER_KEY=$key" >> "$2"
if [ -n "$4" ]; then printf "# %s\n%s\n" "$1" "LITELLM_SALT_KEY=$4" >> "$2"; fi
