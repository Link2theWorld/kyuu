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

// keyFunctions are the shell functions with which contain.sh and rollback.sh change an authorized_keys file.
const keyFunctions = `put() {
    dd if="$1" of="$2" conv=notrunc 2>/dev/null && truncate -s $(($(wc -c < "$1"))) "$2" && cmp -s "$1" "$2"
}

# write_keys puts the content of $2 into the authorized_keys file $1 and keeps the file itself: sshd ignores a file,
# and with it every key of the account, when its owner, mode or SELinux label is not what it expects.
write_keys() {
    old=$(mktemp)
    cat "$1" > "$old"
    if put "$2" "$1"; then return 0; fi
    echo "$1 could not be written. Its old content is in $old." >&2
    put "$old" "$1"
    return 1
}

`

// quarantineFunction comments out one key. It uses accountFunctions and keyFunctions.
const quarantineFunction = `quarantine_key() {
    if [ ! -f "$2" ] || [ -L "$2" ]; then not_done "$2 is not a regular file"; return 0; fi
    new=$(mktemp)
    found='' others=''
    while IFS= read -r line || [ -n "$line" ]; do
        case $(printf '%s\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{ print $2 }') in
            "$3") found=yes line="# KYUU_QUARANTINED:$3 $line" ;;
            SHA256:*) others=yes ;;
        esac
        printf '%s\n' "$line"
    done < "$2" > "$new"
    if [ -z "$found" ]; then
        not_done "$2 does not hold the key $3"
    elif [ -z "$others" ] && ! another_admin "$1"; then
        not_done "$1 has no other key, and nobody else can log in with a key and become root"
    elif write_keys "$2" "$new"; then
        echo "The key $3 no longer opens the account $1. rollback.sh puts it back."
    else
        status=1
    fi
    rm -f "$new"
}

`

func renderRestoreKeyCommands(b *strings.Builder, path, fingerprint string) {
	fmt.Fprintf(b, `if [ -f %[1]s ]; then
    new=$(mktemp)
    sed 's|^# KYUU_QUARANTINED:%[2]s ||' %[1]s > "$new"
    write_keys %[1]s "$new"
    rm -f "$new"
fi
`, posixQuote(path), fingerprint)
}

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
