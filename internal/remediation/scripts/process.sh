# Stops a program that looks like one of an attacker, lets it go on or ends it, together with what it started.
# $1 STOP, CONT or KILL, $2 process, $3 its start in /proc/<pid>/stat. Copies of what runs go beside this file.
set -eu
umask 077
field() { tr "\n" " " 2>/dev/null < "/proc/$1/stat" | sed "s/.*) //" | cut -d " " -f "$2"; }
# The number can belong to another program by now.
[ "$(field "$2" 20)" = "$3" ] || { echo "Process $2 has ended."; exit 0; }
up=$$
while [ "${up:-0}" -gt 1 ]; do
    if [ "$up" = "$2" ]; then echo "You are working in process $2, so nothing was changed."; exit 1; fi
    up=$(field "$up" 2)
done
# As long as it runs, it can start programs that are not in the list below.
[ "$1" = KILL ] || kill -s "$1" "$2"
all=$(ps -e -o pid= -o ppid= | awk -v top="$2" "
    { up[\$1] = \$2 }
    END { for (p in up) { q = p; for (n = 0; n < 99 && q + 0 > 1 && q - top; n++) q = up[q]; if (q == top) print p } }")
[ "$1" = CONT ] || for p in $all; do
    digest=$(sha256sum 2>/dev/null < "/proc/$p/exe" | cut -d " " -f 1)
    copy=${0%/*}/$digest.exe
    [ -z "$digest" ] || [ -e "$copy" ] || cat "/proc/$p/exe" > "$copy" || true
    {
        echo "$digest"
        cat "/proc/$p/status" "/proc/$p/cgroup"
        ls -l "/proc/$p/cwd" "/proc/$p/exe" "/proc/$p/fd"
    } > "${0%/*}/$p-$(field "$p" 20).txt" 2>/dev/null || true
done
kill -s "$1" $all 2>/dev/null || true
