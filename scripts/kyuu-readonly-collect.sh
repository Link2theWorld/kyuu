#!/bin/sh
# KYUU v0.1 — Read-Only Host Fact Collector
# License: GNU AGPL-3.0
#
# Security contract:
#   - Strictly read-only: performs zero filesystem writes, zero service mutations,
#     zero outbound network connections, and zero active probing (No Hack-Back).
#   - Ignores SSH_ORIGINAL_COMMAND completely when invoked via SSH forced command.
#   - Never emits plaintext secret values from .env files into raw stdout/logs;
#     only variable names, file locations, and SHA-256 digests are emitted.

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

# When invoked over SSH forced command, ignore any client-supplied arguments or
# SSH_ORIGINAL_COMMAND to enforce a fixed, immutable read-only execution path.
MODE="full"
ROOT_PREFIX=""

if [ -n "${SSH_CONNECTION:-}" ] || [ -n "${SSH_CLIENT:-}" ] || [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
    unset SSH_ORIGINAL_COMMAND
else
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --read-protected)
                MODE="protected"
                shift
                ;;
            --fixture-root)
                if [ "$#" -lt 2 ]; then
                    echo "error: --fixture-root requires a directory path" >&2
                    exit 2
                fi
                ROOT_PREFIX="$2"
                shift 2
                ;;
            --help|-h)
                echo "Usage: kyuu-readonly-collect.sh [--read-protected] [--fixture-root DIR]"
                exit 0
                ;;
            *)
                echo "error: unsupported argument: $1" >&2
                exit 2
                ;;
        esac
    done
fi

sha256_stdin() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 | awk '{print $NF}'
    else
        echo "unavailable"
    fi
}

emit_sudoers_files() {
    base_etc="$1"
    if [ -r "${base_etc}/sudoers" ]; then
        echo "[/etc/sudoers]"
        awk '!/^[[:space:]]*#/ && NF > 0 { print }' "${base_etc}/sudoers"
    fi
    if [ -d "${base_etc}/sudoers.d" ]; then
        for f in "${base_etc}/sudoers.d"/*; do
            [ -f "$f" ] || continue
            [ -r "$f" ] || continue
            case "$(basename "$f")" in
                README|*.bak|*~) continue ;;
            esac
            echo "[/etc/sudoers.d/$(basename "$f")]"
            awk '!/^[[:space:]]*#/ && NF > 0 { print }' "$f"
        done
    fi
}

emit_authorized_keys_from_passwd() {
    passwd_file="$1"
    prefix="$2"
    [ -r "$passwd_file" ] || return 0
    while IFS=: read -r uname _ _ _ _ homedir _; do
        [ -n "$uname" ] || continue
        [ -n "$homedir" ] || continue
        ak_real="${prefix}${homedir}/.ssh/authorized_keys"
        ak_display="${homedir}/.ssh/authorized_keys"
        if [ -f "$ak_real" ] && [ -r "$ak_real" ]; then
            echo "[user=${uname} path=${ak_display}]"
            awk '!/^[[:space:]]*#/ && NF > 0 { print }' "$ak_real"
        fi
    done < "$passwd_file"
}

# Privileged read-only helper mode invoked strictly via /etc/sudoers.d/kyuu-ro
# with zero user-controlled parameters.
if [ "$MODE" = "protected" ]; then
    echo "===KYUU_PROTECTED_SUDOERS==="
    emit_sudoers_files "/etc"
    echo "===KYUU_PROTECTED_AUTHORIZED_KEYS==="
    emit_authorized_keys_from_passwd "/etc/passwd" ""
    exit 0
fi

ETC_DIR="${ROOT_PREFIX}/etc"
VAR_DIR="${ROOT_PREFIX}/var"

OS_ID="unknown"
OS_VERSION="unknown"
if [ -r "${ETC_DIR}/os-release" ]; then
    OS_ID=$(awk -F= '$1=="ID" { gsub(/"/, "", $2); print $2 }' "${ETC_DIR}/os-release")
    OS_VERSION=$(awk -F= '$1=="VERSION_ID" { gsub(/"/, "", $2); print $2 }' "${ETC_DIR}/os-release")
fi

HOST_NAME="unknown"
if [ -n "$ROOT_PREFIX" ]; then
    HOST_NAME=$(basename "$ROOT_PREFIX")
elif command -v hostname >/dev/null 2>&1; then
    HOST_NAME=$(hostname 2>/dev/null || uname -n)
fi

NOW_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "unknown")

echo "===KYUU_META==="
echo "host=${HOST_NAME}"
echo "collected_at=${NOW_UTC}"
echo "os_id=${OS_ID:-unknown}"
echo "os_version=${OS_VERSION:-unknown}"

# 1. passwd
echo "===KYUU_SECTION:passwd==="
if [ -r "${ETC_DIR}/passwd" ]; then
    cat "${ETC_DIR}/passwd"
fi

# 2. group
echo "===KYUU_SECTION:group==="
if [ -r "${ETC_DIR}/group" ]; then
    cat "${ETC_DIR}/group"
fi

# 3. sudoers & 4. authorized_keys
PROTECTED_OUT=""
if [ -z "$ROOT_PREFIX" ] && [ ! -r "/etc/sudoers" ] && command -v sudo >/dev/null 2>&1; then
    PROTECTED_OUT=$(sudo -n /usr/local/bin/kyuu-readonly-collect.sh --read-protected 2>/dev/null || true)
fi

echo "===KYUU_SECTION:sudoers==="
if [ -n "$PROTECTED_OUT" ]; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_SUDOERS===$/ { flag=1; next }
        /^===KYUU_PROTECTED_AUTHORIZED_KEYS===$/ { flag=0 }
        flag { print }
    '
else
    emit_sudoers_files "$ETC_DIR"
fi

echo "===KYUU_SECTION:authorized_keys==="
if [ -n "$PROTECTED_OUT" ]; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_AUTHORIZED_KEYS===$/ { flag=1; next }
        flag { print }
    '
elif [ -r "${ETC_DIR}/passwd" ]; then
    emit_authorized_keys_from_passwd "${ETC_DIR}/passwd" "$ROOT_PREFIX"
fi

# 5. lastlog
echo "===KYUU_SECTION:lastlog==="
if [ -n "$ROOT_PREFIX" ] && [ -r "${VAR_DIR}/log/lastlog.txt" ]; then
    cat "${VAR_DIR}/log/lastlog.txt"
elif command -v lastlog >/dev/null 2>&1; then
    lastlog 2>/dev/null || sudo -n /usr/bin/lastlog 2>/dev/null || true
elif command -v lastlog2 >/dev/null 2>&1; then
    lastlog2 2>/dev/null || true
fi
if [ -r "${VAR_DIR}/log/auth.log" ]; then
    earliest_line=$(head -n 1 "${VAR_DIR}/log/auth.log" 2>/dev/null || true)
    if [ -n "$earliest_line" ]; then
        earliest_ts=$(printf '%s\n' "$earliest_line" | awk '{print $1}')
        echo "auth_log_earliest=${earliest_ts}"
    fi
fi

# 6. packages (dpkg / rpm / apk)
echo "===KYUU_SECTION:packages==="
if [ -r "${VAR_DIR}/lib/dpkg/status" ]; then
    echo "manager=dpkg os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    awk '
        /^Package:/ { pkg=$2; ver=""; arch=""; src=""; ok=0 }
        /^Status:.*installed/ { ok=1 }
        /^Architecture:/ { arch=$2 }
        /^Source:/ { src=$2 }
        /^Version:/ { ver=$2 }
        /^$/ {
            if (ok && pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
            pkg=""; ver=""; arch=""; src=""; ok=0
        }
        END {
            if (ok && pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
        }
    ' "${VAR_DIR}/lib/dpkg/status"
elif [ -z "$ROOT_PREFIX" ] && command -v rpm >/dev/null 2>&1; then
    echo "manager=rpm os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' 2>/dev/null || true
elif [ -r "${ETC_DIR}/apk/world" ] && [ -r "${ROOT_PREFIX}/lib/apk/db/installed" ]; then
    echo "manager=apk os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    awk -F: '
        /^P:/ { pkg=$2 }
        /^V:/ { ver=$2 }
        /^A:/ { arch=$2 }
        /^o:/ { src=$2 }
        /^$/ {
            if (pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
            pkg=""; ver=""; arch=""; src=""
        }
    ' "${ROOT_PREFIX}/lib/apk/db/installed"
fi

# 7. listening_sockets
echo "===KYUU_SECTION:listening_sockets==="
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/network/listening_sockets.txt" ]; then
    cat "${ROOT_PREFIX}/network/listening_sockets.txt"
elif command -v ss >/dev/null 2>&1; then
    sudo -n /usr/bin/ss -tulnp 2>/dev/null || ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -tulnp 2>/dev/null || netstat -an 2>/dev/null || true
fi

# 8. firewall
echo "===KYUU_SECTION:firewall==="
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/network/ufw_status.txt" ]; then
    cat "${ROOT_PREFIX}/network/ufw_status.txt"
elif [ -z "$ROOT_PREFIX" ]; then
    if command -v ufw >/dev/null 2>&1; then
        sudo -n /usr/sbin/ufw status verbose 2>/dev/null || true
    fi
    if command -v nft >/dev/null 2>&1; then
        sudo -n /usr/sbin/nft list ruleset 2>/dev/null || true
    elif command -v iptables >/dev/null 2>&1; then
        sudo -n /usr/sbin/iptables -S 2>/dev/null || true
    fi
fi

# 9. tunnels (Tailscale / WireGuard / Cloudflare Tunnel)
echo "===KYUU_SECTION:tunnels==="
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/network/tunnels.txt" ]; then
    cat "${ROOT_PREFIX}/network/tunnels.txt"
elif [ -z "$ROOT_PREFIX" ]; then
    found_tunnel=0
    if command -v ip >/dev/null 2>&1; then
        ts_addr=$(ip -o -4 addr show dev tailscale0 2>/dev/null | awk '{print $4}' || true)
        if [ -n "$ts_addr" ]; then
            echo "tailscale interface=tailscale0 ipv4=${ts_addr}"
            found_tunnel=1
        fi
        wg_ifaces=$(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' || true)
        if [ -n "$wg_ifaces" ]; then
            for iface in $wg_ifaces; do
                wg_addr=$(ip -o -4 addr show dev "$iface" 2>/dev/null | awk '{print $4}' || true)
                echo "wireguard interface=${iface} ipv4=${wg_addr:-none}"
                found_tunnel=1
            done
        fi
    fi
    if command -v pgrep >/dev/null 2>&1; then
        if pgrep -x cloudflared >/dev/null 2>&1; then
            echo "cloudflare_tunnel process=cloudflared status=active"
            found_tunnel=1
        fi
    fi
    if [ "$found_tunnel" -eq 0 ]; then
        echo "none"
    fi
else
    echo "none"
fi

# 10. proxy_configs (Caddy / Nginx / Traefik — routes only, redact inline password/secret tokens)
sanitize_proxy_stream() {
    sed -E \
        -e 's/((password|passwd|secret|token|api_key|apikey)[[:space:]]*[:=][[:space:]]*)[^[:space:];"#]+/\1[REDACTED_BY_COLLECTOR]/Ig' \
        -e 's#(postgres|postgresql|mysql|redis|mongodb)://([^:/@]+):[^@]+@#\1://\2:[REDACTED_BY_COLLECTOR]@#Ig'
}

echo "===KYUU_SECTION:proxy_configs==="
printed_proxy=0
for rel_cfg in \
    "/etc/caddy/Caddyfile" \
    "/etc/nginx/nginx.conf" \
    "/etc/traefik/traefik.yml" \
    "/data/coolify/proxy/traefik.yml" \
    "/data/coolify/proxy/dynamic/routes.yml"
do
    full_cfg="${ROOT_PREFIX}${rel_cfg}"
    if [ -f "$full_cfg" ] && [ -r "$full_cfg" ]; then
        echo "[${rel_cfg}]"
        sanitize_proxy_stream < "$full_cfg"
        printed_proxy=1
    fi
done
if [ "$printed_proxy" -eq 0 ]; then
    echo "none"
fi

# Safe .env metadata section: inspects candidate deployment directories for .env files
# and emits ONLY key names, line numbers, and SHA-256 digests — NEVER raw secret values.
echo "===KYUU_SECTION:env_metadata==="
for env_base in \
    "${ROOT_PREFIX}/data/coolify/applications" \
    "${ROOT_PREFIX}/opt" \
    "${ROOT_PREFIX}/srv"
do
    [ -d "$env_base" ] || continue
    for env_file in "$env_base"/*/.env "$env_base"/.env; do
        [ -f "$env_file" ] || continue
        [ -r "$env_file" ] || continue
        disp_path="$env_file"
        if [ -n "$ROOT_PREFIX" ]; then
            disp_path="${env_file#"$ROOT_PREFIX"}"
        fi
        lineno=0
        while IFS= read -r raw_line || [ -n "$raw_line" ]; do
            lineno=$((lineno + 1))
            case "$raw_line" in
                ""|\#*|[[:space:]]\#*) continue ;;
            esac
            case "$raw_line" in
                *=*)
                    key_part=$(printf '%s' "$raw_line" | sed -E 's/^[[:space:]]*export[[:space:]]+//; s/=.*$//')
                    val_part=$(printf '%s' "$raw_line" | sed -E 's/^[^=]*=//; s/^["'\'']//; s/["'\'']$//')
                    if [ -n "$key_part" ] && [ -n "$val_part" ]; then
                        val_hash=$(printf '%s' "$val_part" | sha256_stdin)
                        printf '%s:%d:%s:sha256=%s\n' "$disp_path" "$lineno" "$key_part" "$val_hash"
                    fi
                    ;;
            esac
        done < "$env_file"
    done
done

echo "===KYUU_END==="
