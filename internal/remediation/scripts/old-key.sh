# $1 mark, $2 file
if [ -e "$2" ]; then
    made=$(grep -c "^# $1 file" "$2") || :
    sed -i -E --follow-symlinks "/^# $1 file/d;/^# $1$/,+1d;s/^# $1: //" "$2"
    if [ "$made" = 1 ] && [ -z "$(cat "$2")" ]; then rm "$2"; fi
fi
