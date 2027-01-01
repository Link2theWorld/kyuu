#!/bin/sh
# KYUU — takes off this server what kyuu-target-init.sh put on it
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#
# Run it as root. The blocks of KYUU end first, then its accounts and files go. It changes no other rule of the firewall,
# no other account and no setting of SSH. A fail2ban that KYUU stopped starts again. What you changed with the commands of
# KYUU stays, and so do sudo and util-linux. When a step fails it stops and says so. Running it again does no harm.

set -u
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

ENFORCE=/usr/local/sbin/kyuu-enforce
DOCKER_PROXY=kyuu-docker-socket-proxy

stop() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || stop "run this as root"

# end_blocks removes the rules of KYUU from the firewall.
end_blocks() {
    [ -f "$ENFORCE" ] || return 0
    receipt=$(printf 'KYUU-ENFORCE/1\nop=off\nend\n' | sh "$ENFORCE")
    case "$receipt" in
        *status=ok* | *error=no_firewall*) return 0 ;;
    esac
    printf '%s\n' "$receipt" >&2
    stop "the blocks of KYUU did not all end, so nothing was removed. Restart the server, then run this again"
}

# 1. End every block. KYUU could begin one meanwhile, until its sudoers entry is gone.
end_blocks
rm -f /etc/sudoers.d/kyuu-enforce
end_blocks
if grep -q '^stopped' /etc/kyuu/fail2ban 2>/dev/null; then
    echo "Kept: fail2ban is off, because it did not start again. systemctl status fail2ban says why."
    kept=1 # for the command that the page shows
fi

# field NAME NUMBER: a field of the account in /etc/passwd.
field() { awk -F: -v u="$1" -v n="$2" '$1 == u { print $n; exit }' /etc/passwd; }

# 2. Remove the accounts, with their login keys and what still runs as them.
rm -f /etc/sudoers.d/kyuu-ro
for user in kyuu-ro kyuu-enforce; do
    uid=$(field "$user" 3)
    [ -n "$uid" ] || continue
    [ "$uid" -ne 0 ] || stop "the account $user has the rights of root, which KYUU never gives it"
    home=$(field "$user" 6)
    rm -f "/home/$user/.ssh/authorized_keys"
    for status in /proc/[0-9]*/status; do
        if grep -q "^Uid:[[:space:]]*$uid[[:space:]]" "$status" 2>/dev/null; then
            pid=${status#/proc/}
            kill -KILL "${pid%/status}" 2>/dev/null
        fi
    done
    if command -v userdel >/dev/null 2>&1; then
        if [ "$home" = "/home/$user" ]; then userdel -r "$user" 2>/dev/null; else userdel "$user"; fi
    elif [ "$home" = "/home/$user" ]; then
        deluser --remove-home "$user" 2>/dev/null
    else
        deluser "$user"
    fi
    [ -z "$(field "$user" 3)" ] || stop "the account $user could not be removed"
    echo "Removed the account $user."
done

# 3. Remove the scripts, the list of honeypot logs and the proxy for Docker.
rm -f /usr/local/bin/kyuu-readonly-collect.sh /usr/local/bin/kyuu-look.sh "$ENFORCE" /run/kyuu-enforce.lock /etc/kyuu/decoy-logs /etc/kyuu/fail2ban
rmdir /etc/kyuu 2>/dev/null
if command -v docker >/dev/null 2>&1 && docker container inspect "$DOCKER_PROXY" >/dev/null 2>&1; then
    docker rm -f "$DOCKER_PROXY" >/dev/null || stop "the container $DOCKER_PROXY could not be removed"
fi
# The copies that the setup left with the person who ran it.
home=$(field "${SUDO_USER:-root}" 6)
if [ -n "$home" ]; then
    for name in target-init readonly-collect look enforce target-remove; do rm -f "$home/kyuu-$name.sh"; done
fi

if [ -d /var/lib/kyuu-evidence ]; then
    echo "Kept: /var/lib/kyuu-evidence, the files that you put aside after an intrusion."
    kept=1
fi
echo "KYUU is gone from this server."
