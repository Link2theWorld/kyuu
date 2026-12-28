package containment

import (
	"slices"
	"strings"
)

// The shell functions of contain.sh and rollback.sh. A person may run the scripts on another server than KYUU, so they
// look at that server themselves. Every step is a command that fails when it did not do its work, and says why.

const stepFunctions = `PATH=$PATH:/usr/sbin:/sbin
status=0
not_done() {
    echo "Not done: $1" >&2
    status=1
}

`

// unblockFunction goes by the name of the rules: their expiry is in them, and rollback.sh does not know it.
const unblockFunction = `unblock() {
    command -v "$1" > /dev/null || return 0
    rules=$("$1" -w -S) || return 1
    printf '%s\n' "$rules" | grep -F -e "--comment $2 " | while read -r _ rule; do
        "$1" -w -D $rule || exit 1
    done
}

`

// blockFunction puts all rules of an address there or none. The kernel ends them. FORWARD is the way to containers.
const blockFunction = `block() {
    case $(who -m 2> /dev/null) in *"($2)") echo "You are logged in from $2." >&2; return 1 ;; esac
    ends=$(date -u -d "@$(($(date +%s) + $4))" +%Y-%m-%dT%H:%M:%S) && unblock "$1" "$3" || return 1
    for rule in "INPUT 1 -s $2" "OUTPUT 1 -d $2" "FORWARD 1 -s $2" "FORWARD 1 -d $2"; do
        if ! "$1" -w -I $rule -m comment --comment "$3" -m time --datestop "$ends" -j DROP; then
            unblock "$1" "$3"
            return 1
        fi
    done
    echo "$2 is blocked until $ends UTC. rollback.sh ends it before."
}

`

const onNetworkFunction = `on_network() {
    docker inspect -f '{{json .NetworkSettings.Networks}}' "$1" | grep -q "\"$2\":"
}

`

// cutOffFunction notes the names and the fixed addresses of the container in each network: Docker forgets them. An
// address that is not set is empty before Docker 29, and "invalid IP" since.
const cutOffFunction = `cut_off() {
    note=$(dirname "$0")/$1.networks
    [ -e "$note" ] || docker inspect -f '{{range $net, $c := .NetworkSettings.Networks}}{{range $c.Aliases}}--alias {{.}} {{end}}{{with $c.IPAMConfig}}{{$v4 := printf "%v" .IPv4Address}}{{if and $v4 (ne $v4 "invalid IP")}}--ip {{$v4}} {{end}}{{$v6 := printf "%v" .IPv6Address}}{{if and $v6 (ne $v6 "invalid IP")}}--ip6 {{$v6}} {{end}}{{end}}{{$net}}{{println}}{{end}}' "$1" > "$note" || { rm -f "$note"; return 1; }
    while read -r how; do
        [ -z "$how" ] || ! on_network "$1" "${how##* }" || docker network disconnect "${how##* }" "$1" || return 1
    done < "$note"
}

`

const putBackFunction = `put_back() {
    note=$(dirname "$0")/$1.networks
    [ -e "$note" ] || return 0
    while read -r how; do
        [ -z "$how" ] || on_network "$1" "${how##* }" || docker network connect $how "$1" || return 1
    done < "$note"
    rm -f "$note"
}

`

const adminFunctions = `# logs_in_with_key tells whether sshd lets an account in with a key that is good for a shell.
logs_in_with_key() {
    entry=$(getent passwd "$1") || return 1
    case ${entry##*:} in '' | */nologin | */false) return 1 ;; esac
    closed=$(getent shadow "$1" | cut -d: -f8)
    [ -z "$closed" ] || [ "$closed" -gt $(($(date +%s) / 86400)) ] || return 1
    sshd=$(sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" 2>/dev/null | awk '{ $1 = tolower($1); print }')
    printf '%s\n' "$sshd" | grep -qx 'pubkeyauthentication yes' || return 1
    if [ "$1" = root ] && printf '%s\n' "$sshd" | grep -qxE 'permitrootlogin (no|forced-commands-only)'; then
        return 1
    fi
    if printf '%s\n' "$sshd" | grep -qE '^(allow|deny)(users|groups) ' && ! printf '%s\n' "$sshd" | grep -qx "allowusers $1"; then
        return 1
    fi
    grep -qE '^[[:space:]]*(ssh-|ecdsa-|sk-)' "$(printf '%s\n' "$entry" | cut -d: -f6)/.ssh/authorized_keys" 2>/dev/null
}

# another_admin tells whether somebody else than $1 can still log in and become root.
another_admin() {
    for other in root $(getent group sudo wheel admin | cut -d: -f4 | tr ',' ' '); do
        if [ "$other" != "$1" ] && logs_in_with_key "$other"; then return 0; fi
    done
    return 1
}

`

// lockFunction locks the account only when the person who runs the script names it.
const lockFunction = `# lock_account closes an account for every kind of login and ends its sessions. $2 keeps the date it was to close.
lock_account() {
    entry=$(getent passwd "$1") || { echo "There is no account $1 on this server." >&2; return 1; }
    uid=$(printf '%s\n' "$entry" | cut -d: -f3)
    case ${entry##*:} in '' | */nologin | */false) service=yes ;; *) service= ;; esac
    if [ -n "$service" ] || [ "$uid" -lt 1000 ] || [ -e "/var/lib/systemd/linger/$1" ] ||
        systemctl show -p User --value '*.service' 2>/dev/null | grep -qx "$1"; then
        echo "A service uses the account $1." >&2
    elif [ "$1" = "${SUDO_USER:-}" ] || [ "$uid" = "$(cat /proc/self/loginuid 2>/dev/null)" ]; then
        echo "You are logged in as $1." >&2
    elif ! another_admin "$1"; then
        echo "Nobody but $1 can log in with a key and become root." >&2
    else
        closed=$(getent shadow "$1" | cut -d: -f8)
        [ -e "$2" ] || echo "${closed:--1}" > "$2" || return 1
        chage -E 0 "$1" || return 1
        loginctl terminate-user "$1" 2>/dev/null || true
        echo "$1 is locked. rollback.sh opens it again."
        return 0
    fi
    return 1
}

lock_when_told() {
    if [ "$2" = "lock=$1" ]; then
        lock_account "$1" "$(dirname "$0")/$1.closes"
        return
    fi
    echo "The account $1 stays open. To lock it and end its sessions: sh $0 lock=$1"
    ps -o pid=,args= -u "$1" 2>/dev/null || true
}

`

const unlockFunction = `unlock_account() {
    closes=$(dirname "$0")/$1.closes
    [ -e "$closes" ] || return 0
    chage -E "$(cat "$closes")" "$1" && rm -f "$closes"
}

`

const keyFunctions = `put() {
    dd if="$1" of="$2" conv=notrunc 2>/dev/null && truncate -s $(($(wc -c < "$1"))) "$2" && cmp -s "$1" "$2"
}

# write_keys puts the content of $2 into the authorized_keys file $1 and keeps the file itself: sshd ignores a file,
# and with it every key of the account, when its owner, mode or SELinux label is not what it expects.
write_keys() {
    old=$(mktemp) && cat "$1" > "$old" && cmp -s "$1" "$old" || return 1
    if put "$2" "$1"; then rm -f "$old"; return 0; fi
    echo "$1 could not be written. Its old content is in $old." >&2
    put "$old" "$1"
    return 1
}

`

const quarantineFunction = `quarantine_key() {
    if [ ! -f "$2" ] || [ -L "$2" ]; then echo "$2 is not a regular file." >&2; return 1; fi
    new=$(mktemp) || return 1
    found='' others=''
    while IFS= read -r line || [ -n "$line" ]; do
        case $(printf '%s\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{ print $2 }') in
            "$3") found=yes line="# KYUU_QUARANTINED:$3 $line" ;;
            SHA256:*) others=yes ;;
        esac
        printf '%s\n' "$line"
    done < "$2" > "$new"
    if [ $(($(wc -l < "$new"))) -lt $(($(wc -l < "$2"))) ]; then
        echo "The new content of $2 could not be written." >&2
    elif [ -z "$found" ]; then
        echo "$2 does not hold the key $3." >&2
    elif [ -z "$others" ] && ! another_admin "$1"; then
        echo "$1 has no other key, and nobody else can log in with a key and become root." >&2
    elif write_keys "$2" "$new"; then
        rm -f "$new"
        echo "The key $3 no longer opens the account $1. rollback.sh puts it back."
        return 0
    fi
    rm -f "$new"
    return 1
}

`

const restoreKeyFunction = `restore_key() {
    [ -f "$1" ] || return 0
    new=$(mktemp) && sed "s|^# KYUU_QUARANTINED:$2 ||" "$1" > "$new" && write_keys "$1" "$new" || return 1
    rm -f "$new"
}

`

// writeFunctions puts the functions that the steps of specs need into both scripts.
func writeFunctions(contain, rollback *strings.Builder, specs []ActionSpec) {
	has := func(kinds ...ActionKind) bool {
		return slices.ContainsFunc(specs, func(s ActionSpec) bool { return slices.Contains(kinds, s.Kind()) })
	}
	contain.WriteString(stepFunctions)
	rollback.WriteString(stepFunctions)
	if has(ActionBlockSourceIP) {
		contain.WriteString(unblockFunction + blockFunction)
		rollback.WriteString(unblockFunction)
	}
	if has(ActionIsolateContainerNetwork) {
		contain.WriteString(onNetworkFunction + cutOffFunction)
		rollback.WriteString(onNetworkFunction + putBackFunction)
	}
	if has(ActionLockUserSession, ActionQuarantineSSHKey) {
		contain.WriteString(adminFunctions)
	}
	if has(ActionLockUserSession) {
		contain.WriteString(lockFunction)
		rollback.WriteString(unlockFunction)
	}
	if has(ActionQuarantineSSHKey) {
		contain.WriteString(keyFunctions + quarantineFunction)
		rollback.WriteString(keyFunctions + restoreKeyFunction)
	}
}
