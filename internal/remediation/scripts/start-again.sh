# Creates the containers of services again. When one does not go on running with the new settings, all get the old ones.
# $1 mark of the changed lines, $2 project, $3 services, $4 files with such lines, then the command line of Compose
set -u
mark=$1 project=$2 services=$3 files=$4
shift 4
ids() {
    for service in $services; do
        docker ps -a -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service" \
            --filter label=com.docker.compose.oneoff=False
    done
}
# One line for each container: how often it was started again, and 0 or the error that it ended with.
state() { docker inspect -f "{{.Id}} {{.RestartCount}} {{if .State.Running}}0{{else}}{{.State.ExitCode}}{{end}}" $(ids); }
works() {
    "$@" up -d --no-deps $services || return 1
    was=$(state)
    sleep 10
    is=$(state)
    [ "$was" = "$is" ] && [ -z "$(printf "%s\n" "$is" | grep -v " 0$")" ]
}
if works "$@"; then exit 0; fi
for id in $(ids); do docker logs --tail 5 "$id" 2>&1; done
printf "%s\n" "$files" | while IFS= read -r file; do sed -i --follow-symlinks "s/# $mark: //;/# $mark/d" "$file"; done
"$@" up -d --no-deps $services
echo "The new settings do not work for: $services. The old ones are back."
exit 1
