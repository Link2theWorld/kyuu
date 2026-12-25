# Pauses a container and keeps it from starting with the server, or undoes both.
# $1 pause or unpause, $2 ID of the container, $3 file that holds when it was to restart
set -eu
umask 077
is() { docker inspect -f "$1" "$2"; }
# Another container can have the name by now.
there=$(docker ps -aq -f "id=$2")
[ -n "$there" ] || { echo "The container has been removed."; exit 0; }
paused=$(is "{{.State.Paused}}" "$2")
if [ "$1" = unpause ]; then
    if [ -s "$3" ]; then docker update --restart "$(cat "$3")" "$2" >/dev/null; fi
    if [ "$paused" = true ]; then docker unpause "$2" >/dev/null; else docker start "$2" >/dev/null; fi
    exit 0
fi
restart=$(is "{{.HostConfig.RestartPolicy.Name}}:{{.HostConfig.RestartPolicy.MaximumRetryCount}}" "$2")
case $restart in
    no:*|:*) ;;
    *)
        echo "${restart%:0}" > "$3"
        docker update --restart no "$2" >/dev/null
        ;;
esac
if [ "$paused" = false ] && [ "$(is "{{.State.Running}}" "$2")" = true ]; then docker pause "$2" >/dev/null; fi
