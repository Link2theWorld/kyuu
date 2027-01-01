#!/bin/sh
# KYUU v0.1 — Idempotent Target Host Read-Only Onboarding Script
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#
# Creates the restricted `kyuu-ro` SSH account, installs the root-owned
# read-only collector `/usr/local/bin/kyuu-readonly-collect.sh`, locks
# `~kyuu-ro/.ssh/authorized_keys` with forced-command restrictions, writes a
# minimal `/etc/sudoers.d/kyuu-ro` whitelist, and optionally starts a loopback-
# bound read-only `tecnativa/docker-socket-proxy` container (`POST=0`).
#
# With --decoy-log, --decoy-keys and --decoy-uses it names the logs of
# honeypots on this host in `/etc/kyuu/decoy-logs`, which KYUU then sums up at
# each check.
#
# With --enforce it also installs the separate write channel: the `kyuu-enforce`
# SSH account (its own key, forced command), the root-owned typed firewall
# script `/usr/local/sbin/kyuu-enforce`, and `/etc/sudoers.d/kyuu-enforce`
# allowing only that script, as root, without arguments.

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

KYUU_USER="kyuu-ro"
COLLECTOR_DEST="/usr/local/bin/kyuu-readonly-collect.sh"
LOOK_DEST="/usr/local/bin/kyuu-look.sh"
SUDOERS_DEST="/etc/sudoers.d/kyuu-ro"
DOCKER_PROXY_NAME="kyuu-docker-socket-proxy"
DOCKER_PROXY_IMAGE="tecnativa/docker-socket-proxy:0.2.0"
DOCKER_PROXY_BIND="127.0.0.1:2375:2375"
ENFORCE_USER="kyuu-enforce"
ENFORCE_DEST="/usr/local/sbin/kyuu-enforce"
ENFORCE_SUDOERS_DEST="/etc/sudoers.d/kyuu-enforce"

PUBKEY="${KYUU_PUBKEY:-}"
COLLECTOR_SRC=""
WITH_DOCKER_PROXY=0
DRY_RUN=0
ENFORCE=0
ENFORCE_PUBKEY="${KYUU_ENFORCE_PUBKEY:-}"
ENFORCE_SRC=""
BANNER="/etc/kyuu/fail2ban" # as in kyuu-enforce.sh
REPLACE_BANNER=0
DECOY_LIST="/etc/kyuu/decoy-logs"
DECOY_LOGS=""
WITH_FILES=0

usage() {
    cat <<'EOF'
Usage: kyuu-target-init.sh --pubkey "<ssh-public-key>" [options]

Options:
  --pubkey KEY            SSH public key for the KYUU control plane (or set KYUU_PUBKEY)
  --collector-src PATH    Path to kyuu-readonly-collect.sh (defaults to sibling script)
  --with-docker-proxy     Deploy loopback-only read-only tecnativa/docker-socket-proxy (POST=0)
  --proxy-bind ADDR       Bind address for docker-socket-proxy (default: 127.0.0.1:2375:2375)
  --decoy-log PATH        Log of a honeypot on this host, an absolute path or a quoted glob, one JSON object on
                          each line. This and the next two can be given more than once and replace the list in
                          /etc/kyuu/decoy-logs
  --decoy-keys PATH       List of the fake keys that a honeypot gave away
  --decoy-uses PATH       Log of a listener that the fake keys lead to
  --files                 Do what kyuu-target-init.list next to this script says, and delete that list
  --enforce               Install the kyuu-enforce write channel (separate user, key and sudoers entry)
  --enforce-pubkey KEY    SSH public key of the write identity (or set KYUU_ENFORCE_PUBKEY)
  --enforce-src PATH      Path to kyuu-enforce.sh (defaults to sibling script)
  --replace-fail2ban      With --enforce: KYUU may stop fail2ban once it can block here, and start it again. Nothing stops
                          before that. Taking KYUU off this host starts it again too
  --dry-run               Print planned actions without modifying the host
  -h, --help              Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --pubkey)
            [ "$#" -ge 2 ] || { echo "error: --pubkey requires a value" >&2; exit 2; }
            PUBKEY="$2"
            shift 2
            ;;
        --collector-src)
            [ "$#" -ge 2 ] || { echo "error: --collector-src requires a path" >&2; exit 2; }
            COLLECTOR_SRC="$2"
            shift 2
            ;;
        --with-docker-proxy)
            WITH_DOCKER_PROXY=1
            shift
            ;;
        --proxy-bind)
            [ "$#" -ge 2 ] || { echo "error: --proxy-bind requires IP:PORT:2375" >&2; exit 2; }
            DOCKER_PROXY_BIND="$2"
            shift 2
            ;;
        --decoy-log|--decoy-keys|--decoy-uses)
            [ "$#" -ge 2 ] || { echo "error: $1 requires a path" >&2; exit 2; }
            case "$2" in
                *"
"*) echo "error: $1 takes one path" >&2; exit 2 ;;
                /*) ;;
                *) echo "error: $1 requires an absolute path" >&2; exit 2 ;;
            esac
            # A log stands alone on its line. The others have their kind in front.
            case "$1" in
                --decoy-log) DECOY_LOGS="${DECOY_LOGS}$2
" ;;
                *) DECOY_LOGS="${DECOY_LOGS}${1#--decoy-} $2
" ;;
            esac
            shift 2
            ;;
        --files)
            WITH_FILES=1
            shift
            ;;
        --enforce)
            ENFORCE=1
            shift
            ;;
        --enforce-pubkey)
            [ "$#" -ge 2 ] || { echo "error: --enforce-pubkey requires a value" >&2; exit 2; }
            ENFORCE_PUBKEY="$2"
            shift 2
            ;;
        --enforce-src)
            [ "$#" -ge 2 ] || { echo "error: --enforce-src requires a path" >&2; exit 2; }
            ENFORCE_SRC="$2"
            shift 2
            ;;
        --replace-fail2ban)
            REPLACE_BANNER=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$PUBKEY" ]; then
    echo "error: --pubkey (or KYUU_PUBKEY) is required" >&2
    exit 2
fi

# Reject multi-line or malformed public keys to prevent authorized_keys injection.
check_pubkey() {
    line_count=$(printf '%s\n' "$2" | wc -l | awk '{print $1}')
    if [ "$line_count" -ne 1 ]; then
        echo "error: $1 must be a single-line OpenSSH public key" >&2
        exit 2
    fi
    case "$2" in
        ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp256\ *|ecdsa-sha2-nistp384\ *|ecdsa-sha2-nistp521\ *|sk-ssh-ed25519@openssh.com\ *|sk-ecdsa-sha2-nistp256@openssh.com\ *)
            ;;
        *)
            echo "error: $1 must start with a valid OpenSSH key type (e.g. ssh-ed25519)" >&2
            exit 2
            ;;
    esac
}
check_pubkey --pubkey "$PUBKEY"

if [ "$REPLACE_BANNER" -eq 1 ] && [ "$ENFORCE" -eq 0 ]; then
    echo "error: --replace-fail2ban requires --enforce" >&2
    exit 2
fi
if [ "$ENFORCE" -eq 1 ]; then
    if [ -z "$ENFORCE_PUBKEY" ]; then
        echo "error: --enforce requires --enforce-pubkey (or KYUU_ENFORCE_PUBKEY)" >&2
        exit 2
    fi
    check_pubkey --enforce-pubkey "$ENFORCE_PUBKEY"
    if [ "$(printf '%s' "$ENFORCE_PUBKEY" | awk '{print $2}')" = "$(printf '%s' "$PUBKEY" | awk '{print $2}')" ]; then
        echo "error: --enforce-pubkey must differ from the read-only --pubkey" >&2
        exit 2
    fi
elif [ -n "$ENFORCE_PUBKEY" ]; then
    echo "error: --enforce-pubkey requires --enforce" >&2
    exit 2
fi

# Prevent binding docker-socket-proxy to wildcard 0.0.0.0 / :: addresses.
case "$DOCKER_PROXY_BIND" in
    0.0.0.0:*|\*:|::*|[::]:*)
        echo "error: refusing to bind docker-socket-proxy to a public wildcard address: ${DOCKER_PROXY_BIND}" >&2
        exit 2
        ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -z "$COLLECTOR_SRC" ]; then
    COLLECTOR_SRC="${SCRIPT_DIR}/kyuu-readonly-collect.sh"
fi

if [ ! -f "$COLLECTOR_SRC" ]; then
    echo "error: collector script not found at ${COLLECTOR_SRC}" >&2
    exit 1
fi
# Without this script KYUU still checks the host, and cannot look into one thing in between.
LOOK_SRC="$(dirname -- "$COLLECTOR_SRC")/kyuu-look.sh"
if [ "$ENFORCE" -eq 1 ]; then
    if [ -z "$ENFORCE_SRC" ]; then
        ENFORCE_SRC="${SCRIPT_DIR}/kyuu-enforce.sh"
    fi
    if [ ! -f "$ENFORCE_SRC" ]; then
        echo "error: kyuu-enforce script not found at ${ENFORCE_SRC}" >&2
        exit 1
    fi
fi

# Files that the person wants on this server come in a list next to this script. It is read once, and then it is gone. One
# that a broken connection left behind says nothing about this run.
FILE_LIST=""
if [ "$WITH_FILES" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
    FILE_LIST=$(cat "${SCRIPT_DIR}/kyuu-target-init.list"; echo .)
    rm -f "${SCRIPT_DIR}/kyuu-target-init.list"
fi

FORCED_OPTS="command=\"${COLLECTOR_DEST}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty"
AUTH_LINE="${FORCED_OPTS} ${PUBKEY}"
ENFORCE_AUTH_LINE="command=\"/usr/bin/sudo -n ${ENFORCE_DEST}\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc ${ENFORCE_PUBKEY}"

# lock_password USER: no password opens the account, and its SSH key still does. sshd takes a "!" there, which the adduser
# of Alpine leaves behind, for an account that nobody may use.
lock_password() {
    if command -v usermod >/dev/null 2>&1; then
        usermod -p '*' "$1" >/dev/null 2>&1 || true
    elif command -v chpasswd >/dev/null 2>&1; then
        printf '%s:*\n' "$1" | chpasswd -e >/dev/null 2>&1 || true
    fi
}

# install_script SRC DEST: Alpine comes without /usr/local/sbin.
install_script() {
    [ -d "${2%/*}" ] || install -d -o root -g root -m 0755 "${2%/*}"
    install -o root -g root -m 0755 "$1" "$2"
}

# install_package NAME
install_package() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$1"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q "$1"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q "$1"
    elif command -v apk >/dev/null 2>&1; then
        apk add --quiet "$1"
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install "$1"
    fi
}

has_firewall() {
    command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1
}

# install_sudoers TMP DEST: puts a file into /etc/sudoers.d if visudo accepts it.
install_sudoers() {
    chown root:root "$1"
    chmod 0440 "$1"
    if command -v visudo >/dev/null 2>&1 && ! visudo -cf "$1" >/dev/null 2>&1; then
        # sudo-rs, the default of Ubuntu 26.04, refuses settings that it does not have.
        rules=$(grep -v -e ' !pam_session$' -e ' !requiretty$' "$1")
        printf '%s\n' "$rules" > "$1"
        if ! visudo -cf "$1" >/dev/null 2>&1; then
            rm -f "$1"
            echo "error: generated sudoers file $2 failed visudo validation" >&2
            exit 1
        fi
    fi
    mv -f "$1" "$2"
}

# decoy_list_text: what goes into the list.
decoy_list_text() {
    printf '# Logs of honeypots, one path or glob on each line\n'
    printf '# keys PATH: the fake keys that they gave away. uses PATH: who used one elsewhere\n'
    printf '%s' "$DECOY_LOGS"
}

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] Ensure restricted user '${KYUU_USER}' exists (no sudo/wheel/docker group)"
    echo "[dry-run] Install root-owned collector to ${COLLECTOR_DEST} (0755)"
    if [ -f "$LOOK_SRC" ]; then echo "[dry-run] Install root-owned ${LOOK_DEST} (0755), which reads one thing at a time"; fi
    echo "[dry-run] Write forced-command authorized_keys entry:"
    echo "          ${AUTH_LINE}"
    command -v sudo >/dev/null 2>&1 || echo "[dry-run] Install the package sudo"
    echo "[dry-run] Validate and install minimal sudoers whitelist to ${SUDOERS_DEST} (0440)"
    if [ "$WITH_DOCKER_PROXY" -eq 1 ]; then
        echo "[dry-run] Deploy read-only ${DOCKER_PROXY_IMAGE} (${DOCKER_PROXY_BIND}, POST=0)"
    fi
    if [ -n "$DECOY_LOGS" ]; then
        echo "[dry-run] Write the logs of the honeypots to ${DECOY_LIST} (0600):"
        decoy_list_text | sed 's/^/          /'
    fi
    if [ "$ENFORCE" -eq 1 ]; then
        echo "[dry-run] Ensure write-channel user '${ENFORCE_USER}' exists (no sudo/wheel/docker group)"
        echo "[dry-run] Install root-owned ${ENFORCE_SRC} to ${ENFORCE_DEST} (0755)"
        echo "[dry-run] Write root-owned forced-command authorized_keys entry:"
        echo "          ${ENFORCE_AUTH_LINE}"
        command -v flock >/dev/null 2>&1 || echo "[dry-run] Install the package util-linux"
        has_firewall || echo "[dry-run] Install the package nftables"
        echo "[dry-run] Validate and install ${ENFORCE_SUDOERS_DEST} (0440): ${ENFORCE_DEST} as root, no arguments"
        [ "$REPLACE_BANNER" -eq 0 ] || echo "[dry-run] Write ${BANNER}: KYUU may stop fail2ban, and start it again"
    fi
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "error: kyuu-target-init.sh must be run as root (or pass --dry-run)" >&2
    exit 1
fi

# 1. Create restricted kyuu-ro user idempotently (never in docker, sudo, or wheel)
if ! id -u "$KYUU_USER" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --create-home --home-dir "/home/${KYUU_USER}" --shell /bin/sh "$KYUU_USER"
    elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -h "/home/${KYUU_USER}" -s /bin/sh "$KYUU_USER"
    else
        echo "error: neither useradd nor adduser is available" >&2
        exit 1
    fi
fi

lock_password "$KYUU_USER"

KYUU_HOME=$(awk -F: -v u="$KYUU_USER" '$1==u {print $6}' /etc/passwd)
if [ -z "$KYUU_HOME" ]; then
    echo "error: unable to resolve home directory for ${KYUU_USER}" >&2
    exit 1
fi
KYUU_GROUP=$(id -gn "$KYUU_USER")

# 2. Install collector script owned by root:root (0755) so kyuu-ro cannot modify it
install_script "$COLLECTOR_SRC" "$COLLECTOR_DEST"
LOOK_RULE=""
if [ -f "$LOOK_SRC" ]; then
    install_script "$LOOK_SRC" "$LOOK_DEST"
    # The script has a fixed list of looks and checks its argument itself.
    LOOK_RULE="${KYUU_USER} ALL=(root) NOPASSWD: ${LOOK_DEST}"
else
    rm -f "$LOOK_DEST"
fi

# 3. Configure ~kyuu-ro/.ssh/authorized_keys idempotently with strict forced command
SSH_DIR="${KYUU_HOME}/.ssh"
AUTH_KEYS="${SSH_DIR}/authorized_keys"
install -d -o "$KYUU_USER" -g "$KYUU_GROUP" -m 0700 "$SSH_DIR"

TMP_AK=$(mktemp "${SSH_DIR}/authorized_keys.tmp.XXXXXX")
if [ -f "$AUTH_KEYS" ]; then
    awk -v pub="$PUBKEY" 'index($0, pub) == 0 { print }' "$AUTH_KEYS" > "$TMP_AK"
fi
printf '%s\n' "$AUTH_LINE" >> "$TMP_AK"
chown "${KYUU_USER}:${KYUU_GROUP}" "$TMP_AK"
chmod 0600 "$TMP_AK"
mv -f "$TMP_AK" "$AUTH_KEYS"

# 4. Write minimal /etc/sudoers.d/kyuu-ro whitelist and verify with visudo -cf
if ! command -v sudo >/dev/null 2>&1; then
    echo "Installing sudo: ${KYUU_USER} reads the firewall, the accounts and the SSH settings with it."
    install_package sudo || true
    command -v sudo >/dev/null 2>&1 ||
        echo "warning: sudo could not be installed. KYUU cannot read the firewall, the accounts and the SSH settings of this host." >&2
fi
install -d -o root -g root -m 0750 /etc/sudoers.d
TMP_SUDO=$(mktemp /etc/sudoers.d/.kyuu-ro.tmp.XXXXXX)
cat > "$TMP_SUDO" <<EOF
# Managed by kyuu-target-init.sh — only the read-only collector, with this argument, and single looks
Defaults:${KYUU_USER} !pam_session
${KYUU_USER} ALL=(root) NOPASSWD: ${COLLECTOR_DEST} --read-protected
${LOOK_RULE}
EOF
install_sudoers "$TMP_SUDO" "$SUDOERS_DEST"

# 5. Optionally deploy read-only tecnativa/docker-socket-proxy (POST=0)
if [ "$WITH_DOCKER_PROXY" -eq 1 ]; then
    if ! command -v docker >/dev/null 2>&1; then
        echo "error: --with-docker-proxy requested, but docker CLI was not found" >&2
        exit 1
    fi
    if docker ps -a --format '{{.Names}}' | grep -Fxq "$DOCKER_PROXY_NAME"; then
        docker rm -f "$DOCKER_PROXY_NAME" >/dev/null
    fi
    docker run -d \
        --name "$DOCKER_PROXY_NAME" \
        --restart unless-stopped \
        --read-only \
        --tmpfs /run \
        --security-opt no-new-privileges:true \
        --cap-drop ALL \
        -p "$DOCKER_PROXY_BIND" \
        -e CONTAINERS=1 \
        -e IMAGES=1 \
        -e NETWORKS=1 \
        -e VOLUMES=1 \
        -e INFO=1 \
        -e VERSION=1 \
        -e POST=0 \
        -e AUTH=0 \
        -e SECRETS=0 \
        -e EXEC=0 \
        -e BUILD=0 \
        -e COMMIT=0 \
        -e CONFIGS=0 \
        -e PLUGINS=0 \
        -e SERVICES=0 \
        -e SWARM=0 \
        -e SYSTEM=0 \
        -e TASKS=0 \
        -v /var/run/docker.sock:/var/run/docker.sock:ro \
        "$DOCKER_PROXY_IMAGE" >/dev/null
fi

# 6. Optionally name the logs of the honeypots. kyuu-look.sh reads the list only when root alone can change it, and
# another account that could read it would know what to stay away from.
if [ -n "$DECOY_LOGS" ]; then
    install -d -o root -g root -m 0755 "${DECOY_LIST%/*}"
    TMP_DECOY=$(mktemp "${DECOY_LIST}.tmp.XXXXXX")
    decoy_list_text > "$TMP_DECOY"
    chown root:root "$TMP_DECOY"
    chmod 0600 "$TMP_DECOY"
    mv -f "$TMP_DECOY" "$DECOY_LIST"
elif [ -f "$DECOY_LIST" ] && [ ! -L "$DECOY_LIST" ]; then
    chmod 0600 "$DECOY_LIST"
fi

# 7. Optionally install the kyuu-enforce write channel
if [ "$ENFORCE" -eq 1 ]; then
    if [ ! -x /usr/bin/sudo ]; then
        echo "error: --enforce requires /usr/bin/sudo" >&2
        exit 1
    fi
    if ! id -u "$ENFORCE_USER" >/dev/null 2>&1; then
        if command -v useradd >/dev/null 2>&1; then
            useradd --system --create-home --home-dir "/home/${ENFORCE_USER}" --shell /bin/sh "$ENFORCE_USER"
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -D -h "/home/${ENFORCE_USER}" -s /bin/sh "$ENFORCE_USER"
        else
            echo "error: neither useradd nor adduser is available" >&2
            exit 1
        fi
    fi
    lock_password "$ENFORCE_USER"
    ENFORCE_HOME=$(awk -F: -v u="$ENFORCE_USER" '$1==u {print $6}' /etc/passwd)
    if [ -z "$ENFORCE_HOME" ]; then
        echo "error: unable to resolve home directory for ${ENFORCE_USER}" >&2
        exit 1
    fi

    if ! command -v flock >/dev/null 2>&1; then
        echo "Installing util-linux: its command flock keeps two changes of the firewall apart."
        install_package util-linux || true
        command -v flock >/dev/null 2>&1 ||
            echo "warning: the command flock is missing. KYUU cannot block anything on this host without it." >&2
    fi
    if ! has_firewall; then
        echo "Installing nftables: KYUU blocks with it, and this host has no iptables either."
        install_package nftables || true
        has_firewall ||
            echo "warning: neither nft nor iptables is there. KYUU cannot block anything on this host." >&2
    fi
    install_script "$ENFORCE_SRC" "$ENFORCE_DEST"

    # Root-owned so the write identity cannot change its own forced command.
    ENFORCE_SSH_DIR="${ENFORCE_HOME}/.ssh"
    install -d -o root -g root -m 0755 "$ENFORCE_SSH_DIR"
    TMP_EAK=$(mktemp "${ENFORCE_SSH_DIR}/authorized_keys.tmp.XXXXXX")
    printf '%s\n' "$ENFORCE_AUTH_LINE" > "$TMP_EAK"
    chown root:root "$TMP_EAK"
    chmod 0644 "$TMP_EAK"
    mv -f "$TMP_EAK" "${ENFORCE_SSH_DIR}/authorized_keys"

    TMP_ESUDO=$(mktemp /etc/sudoers.d/.kyuu-enforce.tmp.XXXXXX)
    cat > "$TMP_ESUDO" <<EOF
# Managed by kyuu-target-init.sh — kyuu-enforce write channel
Defaults:${ENFORCE_USER} !pam_session
Defaults:${ENFORCE_USER} !requiretty
Defaults:${ENFORCE_USER} env_keep += "SSH_CLIENT"
${ENFORCE_USER} ALL=(root) NOPASSWD: ${ENFORCE_DEST} ""
EOF
    install_sudoers "$TMP_ESUDO" "$ENFORCE_SUDOERS_DEST"
    if [ "$REPLACE_BANNER" -eq 1 ] && ! grep -q '^stopped' "$BANNER" 2>/dev/null; then
        install -d -o root -g root -m 0755 "${BANNER%/*}"
        rm -f "$BANNER"
        (umask 022; echo may-stop > "$BANNER")
    fi
    echo "KYUU write channel installed for user '${ENFORCE_USER}'."
fi

# place_files: reads the list: "KYUU-FILES/1", then "take PATH SHA256" lines, then at most one "put PATH TIME", after which
# everything is the content. "drop" is a "take" of a file that may never have been there. No program gets a path or a word
# of a file as its argument: every account can read those. The status 6 says that all is done, but a file stays.
place_files() {
    pf_stays=0
    read -r pf_head && [ "$pf_head" = "KYUU-FILES/1" ] || return 4
    while read -r pf_do pf_path pf_rest; do
        [ "$pf_do" != . ] || break
        case "$pf_path" in
            /etc/default/*/* | /etc/conf.d/*/*) return 4 ;;
            /etc/default/* | /etc/conf.d/*) ;;
            *) return 4 ;;
        esac
        case "${pf_path##*/}" in '' | *[!a-z0-9-]*) return 4 ;; esac
        case "$pf_do" in
            take | drop)
                # A file that somebody changed since is no longer ours.
                if [ -f "$pf_path" ] && [ ! -L "$pf_path" ] && [ "$(sha256sum < "$pf_path" | cut -c1-64)" = "$pf_rest" ]; then
                    rm -f "$pf_path" || return 3
                elif [ "$pf_do" = take ] && { [ -e "$pf_path" ] || [ -L "$pf_path" ]; }; then
                    pf_stays=6
                fi
                ;;
            put)
                case "$pf_rest" in '' | *[!0-9]*) return 4 ;; esac
                [ -d "${pf_path%/*}" ] && [ ! -L "${pf_path%/*}" ] || return 5
                if [ -e "$pf_path" ] || [ -L "$pf_path" ]; then
                    # The run before this one may have put it there and lost the connection before it could say so.
                    [ -f "$pf_path" ] && [ ! -L "$pf_path" ] && [ "$(sed '$d' | sha256sum)" = "$(sha256sum < "$pf_path")" ] || return 5
                    return "$pf_stays"
                fi
                (umask 022; set -C; : > "$pf_path") || return 5
                # On a full disk a part of the file would stay, and the next run would take it for that of somebody else.
                sed '$d' > "$pf_path" || { rm -f "$pf_path"; return 3; }
                touch -d "@$pf_rest" /dev/fd/3 3>> "$pf_path" || true
                return "$pf_stays"
                ;;
            *) return 4 ;;
        esac
    done
    return "$pf_stays"
}
pf_status=0
if [ -n "$FILE_LIST" ]; then
    place_files <<EOF || pf_status=$?
$FILE_LIST
EOF
    case "$pf_status" in 0 | 6) ;; *) echo "error: the file could not be put in place (${pf_status})" >&2; exit "$pf_status" ;; esac
fi

echo "KYUU target onboarding complete for user '${KYUU_USER}'."
exit "$pf_status"
