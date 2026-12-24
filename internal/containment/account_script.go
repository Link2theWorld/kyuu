package containment

import (
	"fmt"
	"strings"
)

// accountFunctions are the shell functions with which contain.sh changes an account. A person may run the script on
// another server than KYUU, so it looks at the accounts itself.
const accountFunctions = `status=0
not_done() {
    echo "Not done: $1" >&2
    status=1
}

# logs_in_with_key tells whether sshd lets an account in with a key that is good for a shell.
logs_in_with_key() {
    entry=$(getent passwd "$1") || return 1
    case ${entry##*:} in '' | */nologin | */false) return 1 ;; esac
    closed=$(getent shadow "$1" | cut -d: -f8)
    [ -z "$closed" ] || [ "$closed" -gt $(($(date +%s) / 86400)) ] || return 1
    sshd=$(sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" 2>/dev/null) || return 1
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

# lock_account closes an account for every kind of login and ends its sessions. $2 keeps the date it was to close.
lock_account() {
    entry=$(getent passwd "$1") || { not_done "there is no account $1 on this server"; return 0; }
    uid=$(printf '%s\n' "$entry" | cut -d: -f3)
    case ${entry##*:} in '' | */nologin | */false) service=yes ;; *) service= ;; esac
    if [ -n "$service" ] || [ "$uid" -lt 1000 ] || [ -e "/var/lib/systemd/linger/$1" ] ||
        systemctl show -p User --value '*.service' 2>/dev/null | grep -qx "$1"; then
        not_done "a service uses the account $1"
    elif [ "$1" = "${SUDO_USER:-}" ] || [ "$uid" = "$(cat /proc/self/loginuid 2>/dev/null)" ]; then
        not_done "you are logged in as $1"
    elif ! another_admin "$1"; then
        not_done "nobody but $1 can log in with a key and become root"
    else
        closed=$(getent shadow "$1" | cut -d: -f8)
        [ -e "$2" ] || echo "${closed:--1}" > "$2"
        chage -E 0 "$1"
        loginctl terminate-user "$1" 2>/dev/null || true
        echo "$1 is locked. rollback.sh opens it again."
    fi
}

`

// renderLockCommands locks the account only when the person who runs the script names it.
func renderLockCommands(b *strings.Builder, username string) {
	fmt.Fprintf(b, `if [ "${1-}" = lock=%[1]s ]; then
    lock_account %[1]s "$(dirname "$0")/%[1]s.closes"
else
    echo "The account %[1]s stays open. To lock it and end its sessions: sh $0 lock=%[1]s"
    ps -o pid=,args= -u %[1]s 2>/dev/null || true
fi
`, username)
}

func renderUnlockCommands(b *strings.Builder, username string) {
	fmt.Fprintf(b, `closes=$(dirname "$0")/%[1]s.closes
if [ -e "$closes" ]; then
    chage -E "$(cat "$closes")" %[1]s
    rm -f "$closes"
fi
`, username)
}
