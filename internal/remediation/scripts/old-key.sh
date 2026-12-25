# $1 mark, $2 file
if [ -e "$2" ]; then
    made=$(grep -c "^# $1 file" "$2") || :
    mode=$(sed -n "s/^# $1 mode //p" "$2" | head -n 1)
    sed -i -E --follow-symlinks "/^# $1 (file|mode)/d;/^# $1$/,+1d;s/^# $1: //" "$2"
    if [ -n "$mode" ]; then chmod "$mode" "$2"; fi
    if [ "$made" = 1 ] && [ -z "$(cat "$2")" ]; then rm "$2"; fi
fi
