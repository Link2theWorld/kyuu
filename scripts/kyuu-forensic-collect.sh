#!/bin/sh
# KYUU — Read-Only Host DFIR & Forensic Evidence Collector
# License: GNU AGPL-3.0
#
# Security contract:
#   - Strictly read-only: performs ZERO filesystem writes, ZERO service/process
#     mutations, ZERO outbound network calls, and ZERO active probing.
#   - Ignores SSH_ORIGINAL_COMMAND completely when invoked via SSH forced command.
#   - Strips/redacts inline secret values, private keys, and tokens before stdout.

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

COLLECTOR_VERSION="1.0.0"
ROOT_PREFIX=""

if [ -n "${SSH_CONNECTION:-}" ] || [ -n "${SSH_CLIENT:-}" ] || [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
    unset SSH_ORIGINAL_COMMAND
else
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --fixture-root)
                if [ "$#" -lt 2 ]; then
                    echo "error: --fixture-root requires a directory path" >&2
                    exit 2
                fi
                ROOT_PREFIX="${2%/}"
                shift 2
                ;;
            --help|-h)
                echo "Usage: kyuu-forensic-collect.sh [--fixture-root DIR]"
                exit 0
                ;;
            *)
                echo "error: unsupported argument: $1" >&2
                exit 2
                ;;
        esac
    done
fi

sha256_file() {
    target_f="$1"
    if [ ! -r "$target_f" ]; then
        echo "unreadable"
        return 0
    fi
    out_h=""
    if command -v sha256sum >/dev/null 2>&1; then
        out_h=$(sha256sum "$target_f" 2>/dev/null | awk '{print $1}' || true)
    elif command -v shasum >/dev/null 2>&1; then
        out_h=$(shasum -a 256 "$target_f" 2>/dev/null | awk '{print $1}' || true)
    elif command -v openssl >/dev/null 2>&1; then
        out_h=$(openssl dgst -sha256 "$target_f" 2>/dev/null | awk '{print $NF}' || true)
    fi
    if [ -n "$out_h" ]; then
        echo "$out_h"
    else
        echo "unavailable"
    fi
}

# sanitize_forensic_stream strips multi-line private keys, URI credentials,
# known API tokens, Bearer headers, CLI secret flags, and key=value secrets
# using portable POSIX awk (zero temp files, BSD/mawk/gawk/BusyBox safe).
sanitize_forensic_stream() {
    awk '
    BEGIN { in_pem = 0 }
    {
        line = $0
        if (in_pem) {
            if (line ~ /-----END [A-Z0-9 ]*PRIVATE KEY-----/) {
                in_pem = 0
            }
            next
        }
        if (line ~ /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/) {
            if (line !~ /-----END [A-Z0-9 ]*PRIVATE KEY-----/) {
                in_pem = 1
            }
            print "[REDACTED_PRIVATE_KEY_BY_COLLECTOR]"
            next
        }

        # 1. Redact credentials embedded in URLs (scheme://user:pass@host)
        out = ""
        rest = line
        while (match(rest, /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\/:@[:space:]]+:[^@[:space:]\/]+@/)) {
            pre = substr(rest, 1, RSTART - 1)
            seg = substr(rest, RSTART, RLENGTH)
            post = substr(rest, RSTART + RLENGTH)
            if (seg ~ /\[REDACTED/) {
                out = out pre seg
            } else {
                p1 = index(seg, "://")
                after_scheme = substr(seg, p1 + 3)
                c1 = index(after_scheme, ":")
                user_part = substr(seg, 1, p1 + 2 + c1)
                out = out pre user_part "[REDACTED_BY_COLLECTOR]@"
            }
            rest = post
        }
        line = out rest

        # 2. Redact known high-confidence API/cloud token prefixes (length >= 16)
        out = ""
        rest = line
        while (match(rest, /(AKIA|ASIA)[0-9A-Z]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|xox[baprs]-[A-Za-z0-9-]+|sk-(live|test|proj|ant)-[A-Za-z0-9_-]+|sk_(live|test)_[A-Za-z0-9]+|sk-[A-Za-z0-9]+/)) {
            pre = substr(rest, 1, RSTART - 1)
            tok = substr(rest, RSTART, RLENGTH)
            post = substr(rest, RSTART + RLENGTH)
            if (RLENGTH >= 16) {
                out = out pre "[REDACTED_TOKEN_BY_COLLECTOR]"
            } else {
                out = out pre tok
            }
            rest = post
        }
        line = out rest

        # 3. Redact Authorization: Bearer <token>
        low = tolower(line)
        if (match(low, /bearer[[:space:]]+[^[:space:]"'\'';]+/)) {
            pre = substr(line, 1, RSTART - 1)
            seg = substr(line, RSTART, RLENGTH)
            post = substr(line, RSTART + RLENGTH)
            if (seg !~ /\[REDACTED/) {
                sub(/[[:space:]]+[^[:space:]"'\'';]+$/, " [REDACTED_BY_COLLECTOR]", seg)
            }
            line = pre seg post
        }

        # 4. Redact CLI secret flags (--password=..., --password ..., --token=..., --api-key=...)
        out = ""
        rest = line
        while (1) {
            low_rest = tolower(rest)
            if (!match(low_rest, /--(password|passwd|secret|token|api-key|apikey|access-key|private-key)([[:space:]]+|=)[^[:space:]"'\'';]+/)) {
                break
            }
            pre = substr(rest, 1, RSTART - 1)
            seg = substr(rest, RSTART, RLENGTH)
            post = substr(rest, RSTART + RLENGTH)
            if (seg ~ /\[REDACTED/) {
                out = out pre seg
            } else {
                low_seg = tolower(seg)
                match(low_seg, /^--[a-z-]+/)
                flag_name = substr(seg, 1, RLENGTH)
                out = out pre flag_name "=[REDACTED_BY_COLLECTOR]"
            }
            rest = post
        }
        line = out rest

        # 5. Redact key=value / key: value inline secret assignments
        out = ""
        rest = line
        while (1) {
            low_rest = tolower(rest)
            if (!match(low_rest, /([a-z0-9_.-]+_pwd|[a-z0-9_.-]*(password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|secret_key|client_secret|db_pass|token))[[:space:]]*[:=][[:space:]]*['\''"]?[^[:space:]"'\'';#]+['\''"]?/)) {
                break
            }
            pre = substr(rest, 1, RSTART - 1)
            seg = substr(rest, RSTART, RLENGTH)
            post = substr(rest, RSTART + RLENGTH)
            low_seg = tolower(seg)
            if (seg ~ /\[REDACTED/ || low_seg ~ /^(password_auth|permit_empty_passwords|nopasswd|token_id|token_type|secret_type|secret_kind|secret_hash)[[:space:]]*[:=]/) {
                out = out pre seg
            } else {
                match(seg, /^[^:=]+[:=][[:space:]]*/)
                lhs = substr(seg, 1, RLENGTH)
                out = out pre lhs "[REDACTED_BY_COLLECTOR]"
            }
            rest = post
        }
        line = out rest

        print line
    }
    '
}

strip_prefix_path() {
    raw_p="$1"
    if [ -n "$ROOT_PREFIX" ]; then
        case "$raw_p" in
            "$ROOT_PREFIX"/*)
                printf '%s' "${raw_p#"$ROOT_PREFIX"}"
                return 0
                ;;
            "$ROOT_PREFIX")
                printf '/'
                return 0
                ;;
        esac
    fi
    printf '%s' "$raw_p"
}

resolve_symlink_target() {
    link_p="$1"
    if command -v readlink >/dev/null 2>&1; then
        readlink "$link_p" 2>/dev/null || true
    else
        ls -l "$link_p" 2>/dev/null | awk -F' -> ' 'NF > 1 { print $2 }' || true
    fi
}

stat_macb_line() {
    real_p="$1"
    disp_p="$2"
    [ -e "$real_p" ] || return 0
    st_out=""
    st_try=$(stat -c '%Y %Z %a %u %g %s' "$real_p" 2>/dev/null || true)
    case "$st_try" in
        [0-9]*\ [0-9]*)
            st_out="$st_try"
            ;;
        *)
            st_bsd=$(stat -f '%m %c %Lp %u %g %z' "$real_p" 2>/dev/null || true)
            case "$st_bsd" in
                [0-9]*\ [0-9]*)
                    st_out="$st_bsd"
                    ;;
            esac
            ;;
    esac
    if [ -n "$st_out" ]; then
        printf '%s\n' "$st_out" | awk -v p="$disp_p" '{
            printf "MACB\tpath=%s\tmtime=%s\tctime=%s\tmode=%s\tuid=%s\tgid=%s\tsize=%s\n", p, $1, $2, $3, $4, $5, $6
        }'
    fi
}

classify_exe_flags() {
    exe_val="$1"
    flags=""
    case "$exe_val" in
        *"(deleted)"*)
            flags="deleted"
            ;;
    esac
    case "$exe_val" in
        memfd:*|/memfd:*)
            flags="${flags:+${flags},}memfd"
            ;;
    esac
    case "$exe_val" in
        /tmp/*)
            flags="${flags:+${flags},}tmp_exec"
            ;;
        /var/tmp/*)
            flags="${flags:+${flags},}var_tmp_exec"
            ;;
        /dev/shm/*)
            flags="${flags:+${flags},}dev_shm_exec"
            ;;
    esac
    if [ -z "$flags" ]; then
        echo "none"
    else
        echo "$flags"
    fi
}

ETC_DIR="${ROOT_PREFIX}/etc"
VAR_DIR="${ROOT_PREFIX}/var"
PROC_DIR="${ROOT_PREFIX}/proc"
RUN_DIR="${ROOT_PREFIX}/run"

STARTED_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "1970-01-01T00:00:00Z")
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/meta/started_at" ]; then
    STARTED_UTC=$(head -n 1 "${ROOT_PREFIX}/meta/started_at" | tr -d '\r\n')
fi

HOST_NAME="unknown"
if [ -r "${ETC_DIR}/hostname" ]; then
    HOST_NAME=$(head -n 1 "${ETC_DIR}/hostname" | tr -d '\r\n')
elif [ -n "$ROOT_PREFIX" ]; then
    HOST_NAME=$(basename "$ROOT_PREFIX")
elif command -v hostname >/dev/null 2>&1; then
    HOST_NAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo "unknown")
fi

BOOT_ID="unavailable"
if [ -r "${PROC_DIR}/sys/kernel/random/boot_id" ]; then
    BOOT_ID=$(head -n 1 "${PROC_DIR}/sys/kernel/random/boot_id" | tr -d '\r\n')
fi

UNAME_STR="unknown"
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/meta/uname.txt" ]; then
    UNAME_STR=$(head -n 1 "${ROOT_PREFIX}/meta/uname.txt" | tr -d '\r\n')
elif [ -n "$ROOT_PREFIX" ] && [ -r "${PROC_DIR}/version" ]; then
    UNAME_STR=$(head -n 1 "${PROC_DIR}/version" | tr -d '\r\n')
elif command -v uname >/dev/null 2>&1; then
    UNAME_STR=$(uname -a 2>/dev/null || echo "unknown")
fi

OS_ID="unknown"
OS_VERSION="unknown"
if [ -r "${ETC_DIR}/os-release" ]; then
    OS_ID=$(awk -F= '$1=="ID" { gsub(/"/, "", $2); print $2 }' "${ETC_DIR}/os-release")
    OS_VERSION=$(awk -F= '$1=="VERSION_ID" { gsub(/"/, "", $2); print $2 }' "${ETC_DIR}/os-release")
fi

# ---------------------------------------------------------------------------
# 1. meta
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:meta==="
echo "collector_version=${COLLECTOR_VERSION}"
echo "hostname=${HOST_NAME:-unknown}"
echo "boot_id=${BOOT_ID:-unavailable}"
echo "uname=${UNAME_STR:-unknown}"
echo "os_id=${OS_ID:-unknown}"
echo "os_version=${OS_VERSION:-unknown}"
echo "started_at=${STARTED_UTC}"
echo "completed_at=${STARTED_UTC}"

# ---------------------------------------------------------------------------
# 2. processes
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:processes==="
lookup_user_by_uid() {
    q_uid="$1"
    if [ -r "${ETC_DIR}/passwd" ]; then
        u_found=$(awk -F: -v u="$q_uid" '$3 == u { print $1; exit }' "${ETC_DIR}/passwd")
        if [ -n "$u_found" ]; then
            echo "$u_found"
            return 0
        fi
    fi
    echo "$q_uid"
}

hash_suspicious_exe() {
    proc_exe_link="$1"
    norm_exe="$2"
    clean_exe=$(printf '%s' "$norm_exe" | sed 's/ (deleted)$//')
    if [ -n "$ROOT_PREFIX" ]; then
        cand="${ROOT_PREFIX}${clean_exe}"
        if [ -f "$cand" ] && [ -r "$cand" ]; then
            sha256_file "$cand"
            return 0
        fi
    fi
    if [ -n "$proc_exe_link" ] && [ -r "$proc_exe_link" ]; then
        h_val=$(sha256_file "$proc_exe_link")
        if [ "$h_val" != "unreadable" ] && [ "$h_val" != "unavailable" ]; then
            echo "$h_val"
            return 0
        fi
    fi
    if [ -z "$ROOT_PREFIX" ] && [ -f "$clean_exe" ] && [ -r "$clean_exe" ]; then
        sha256_file "$clean_exe"
        return 0
    fi
    echo "none"
}

collect_procfs_processes() {
    p_root="$1"
    for pdir in "${p_root}"/[0-9]*; do
        [ -d "$pdir" ] || continue
        pid=$(basename "$pdir")
        case "$pid" in
            *[!0-9]*) continue ;;
        esac
        ppid="0"
        uid="0"
        if [ -r "${pdir}/status" ]; then
            ppid=$(awk '$1=="PPid:" { print $2; exit }' "${pdir}/status")
            uid=$(awk '$1=="Uid:" { print $2; exit }' "${pdir}/status")
        fi
        user=$(lookup_user_by_uid "${uid:-0}")
        comm="unknown"
        if [ -r "${pdir}/comm" ]; then
            comm=$(head -n 1 "${pdir}/comm" | tr -d '\r\n\t')
        fi
        lstart="unknown"
        if [ -r "${pdir}/lstart" ]; then
            lstart=$(head -n 1 "${pdir}/lstart" | tr -d '\r\n\t')
        fi
        etime="00:00"
        if [ -r "${pdir}/etime" ]; then
            etime=$(head -n 1 "${pdir}/etime" | tr -d '\r\n\t')
        fi
        args="$comm"
        if [ -r "${pdir}/cmdline" ]; then
            raw_cmd=$(tr '\000\t\r\n' '    ' < "${pdir}/cmdline" | sed 's/[[:space:]]*$//')
            if [ -n "$raw_cmd" ]; then
                args=$(printf '%s\n' "$raw_cmd" | sanitize_forensic_stream)
            fi
        fi
        exe_raw=""
        if [ -L "${pdir}/exe" ]; then
            exe_raw=$(resolve_symlink_target "${pdir}/exe")
        elif [ -r "${pdir}/exe_target" ]; then
            exe_raw=$(head -n 1 "${pdir}/exe_target" | tr -d '\r\n')
        fi
        exe_norm=$(strip_prefix_path "${exe_raw:-unknown}")
        flags=$(classify_exe_flags "$exe_norm")
        exe_hash="none"
        if [ "$flags" != "none" ]; then
            exe_hash=$(hash_suspicious_exe "${pdir}/exe" "$exe_norm")
        fi
        printf 'PROC\tpid=%s\tppid=%s\tuid=%s\tuser=%s\tstart=%s\tetime=%s\tcomm=%s\texe=%s\tflags=%s\tsha256=%s\targs=%s\n' \
            "$pid" "${ppid:-0}" "${uid:-0}" "${user:-0}" "${lstart:-unknown}" "${etime:-00:00}" \
            "${comm:-unknown}" "${exe_norm:-unknown}" "$flags" "$exe_hash" "$args"
    done
    return 0
}

if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${ROOT_PREFIX}/forensics/processes.tsv" ]; then
        sanitize_forensic_stream < "${ROOT_PREFIX}/forensics/processes.tsv"
    fi
    if [ -d "$PROC_DIR" ]; then
        collect_procfs_processes "$PROC_DIR" || true
    fi
elif [ -d "/proc/1" ]; then
    collect_procfs_processes "/proc" || true
else
    ps -axo pid=,ppid=,uid=,user=,etime=,ucomm=,command= 2>/dev/null | sanitize_forensic_stream | while read -r pid ppid uid user etime comm args; do
        [ -n "${pid:-}" ] || continue
        case "$pid" in
            *[!0-9]*) continue ;;
        esac
        printf 'PROC\tpid=%s\tppid=%s\tuid=%s\tuser=%s\tstart=unknown\tetime=%s\tcomm=%s\texe=unknown\tflags=none\tsha256=none\targs=%s\n' \
            "$pid" "${ppid:-0}" "${uid:-0}" "${user:-unknown}" "${etime:-00:00}" \
            "${comm:-unknown}" "${args:-$comm}"
    done || true
fi

# ---------------------------------------------------------------------------
# 3. network_sockets
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:network_sockets==="
echo "[connections]"
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${ROOT_PREFIX}/network/ss_tupna.txt" ]; then
        cat "${ROOT_PREFIX}/network/ss_tupna.txt"
    elif [ -r "${ROOT_PREFIX}/network/netstat.txt" ]; then
        cat "${ROOT_PREFIX}/network/netstat.txt"
    fi
elif command -v ss >/dev/null 2>&1; then
    ss -tupna 2>/dev/null || ss -tuna 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -tupna 2>/dev/null || netstat -an 2>/dev/null || true
fi

echo "[neighbors]"
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${ROOT_PREFIX}/network/neighbors.txt" ]; then
        cat "${ROOT_PREFIX}/network/neighbors.txt"
    elif [ -r "${PROC_DIR}/net/arp" ]; then
        cat "${PROC_DIR}/net/arp"
    fi
elif command -v ip >/dev/null 2>&1; then
    ip neigh show 2>/dev/null || true
elif command -v arp >/dev/null 2>&1; then
    arp -an 2>/dev/null || true
elif [ -r "/proc/net/arp" ]; then
    cat "/proc/net/arp" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 4. kernel_ebpf
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:kernel_ebpf==="
echo "[kernel_modules]"
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${PROC_DIR}/modules" ]; then
        cat "${PROC_DIR}/modules"
    elif [ -r "${ROOT_PREFIX}/kernel/lsmod.txt" ]; then
        cat "${ROOT_PREFIX}/kernel/lsmod.txt"
    fi
elif [ -r "/proc/modules" ]; then
    cat "/proc/modules" 2>/dev/null || true
elif command -v lsmod >/dev/null 2>&1; then
    lsmod 2>/dev/null || true
fi

echo "[ebpf_programs]"
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${ROOT_PREFIX}/kernel/bpftool_prog.txt" ]; then
        cat "${ROOT_PREFIX}/kernel/bpftool_prog.txt"
    fi
elif command -v bpftool >/dev/null 2>&1; then
    bpftool prog show 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 5. persistence
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:persistence==="
echo "[ld_so_preload]"
if [ -f "${ETC_DIR}/ld.so.preload" ] && [ -r "${ETC_DIR}/ld.so.preload" ]; then
    ld_hash=$(sha256_file "${ETC_DIR}/ld.so.preload")
    printf 'PRELOAD_FILE\tpath=/etc/ld.so.preload\tsha256=%s\n' "$ld_hash"
    awk '!/^[[:space:]]*#/ && NF > 0 { printf "PRELOAD_ENTRY\tpath=/etc/ld.so.preload\tentry=%s\n", $0 }' "${ETC_DIR}/ld.so.preload" | sanitize_forensic_stream
fi

echo "[cron]"
emit_cron_file() {
    cf="$1"
    [ -f "$cf" ] && [ -r "$cf" ] || return 0
    disp=$(strip_prefix_path "$cf")
    chash=$(sha256_file "$cf")
    printf 'CRON_FILE\tpath=%s\tsha256=%s\n' "$disp" "$chash"
    awk -v p="$disp" '!/^[[:space:]]*#/ && NF > 0 { printf "CRON_ENTRY\tpath=%s\tentry=%s\n", p, $0 }' "$cf" | sanitize_forensic_stream
}

emit_cron_file "${ETC_DIR}/crontab"
for cdir in \
    "${ETC_DIR}/cron.d" \
    "${ETC_DIR}/cron.hourly" \
    "${ETC_DIR}/cron.daily" \
    "${ETC_DIR}/cron.weekly" \
    "${ETC_DIR}/cron.monthly" \
    "${VAR_DIR}/spool/cron/crontabs" \
    "${VAR_DIR}/spool/cron"
do
    [ -d "$cdir" ] || continue
    for cf in "$cdir"/*; do
        [ -f "$cf" ] || continue
        case "$(basename "$cf")" in
            .placeholder|README|*.dpkg-*|*.rpm*) continue ;;
        esac
        emit_cron_file "$cf"
    done
done

echo "[systemd_units]"
for sdir in "${ETC_DIR}/systemd/system" "${RUN_DIR}/systemd/system"; do
    [ -d "$sdir" ] || continue
    for uf in "$sdir"/*.service "$sdir"/*.timer "$sdir"/*/*.service "$sdir"/*/*.timer; do
        [ -f "$uf" ] && [ -r "$uf" ] || continue
        disp=$(strip_prefix_path "$uf")
        uhash=$(sha256_file "$uf")
        umtime="0"
        st_m=$(stat -c '%Y' "$uf" 2>/dev/null || stat -f '%m' "$uf" 2>/dev/null || echo "0")
        case "$st_m" in
            [0-9]*) umtime="$st_m" ;;
        esac
        printf 'SYSTEMD_UNIT\tpath=%s\tmtime=%s\tsha256=%s\n' "$disp" "$umtime" "$uhash"
        awk -v p="$disp" '
            /^[[:space:]]*(ExecStart|ExecStartPre|ExecStartPost|ExecReload|ExecStop|OnCalendar|OnBootSec|OnUnitActiveSec|User|EnvironmentFile)[[:space:]]*=/ {
                printf "SYSTEMD_DIRECTIVE\tpath=%s\tentry=%s\n", p, $0
            }
        ' "$uf" | sanitize_forensic_stream
    done
done

echo "[sshd_config]"
for scfg in "${ETC_DIR}/ssh/sshd_config" "${ETC_DIR}/ssh/sshd_config.d"/*.conf; do
    [ -f "$scfg" ] && [ -r "$scfg" ] || continue
    disp=$(strip_prefix_path "$scfg")
    awk -v p="$disp" '
        !/^[[:space:]]*#/ && tolower($1) ~ /^(authorizedkeyscommand|authorizedkeyscommanduser|authorizedkeysfile|permitrootlogin)$/ {
            printf "SSHD_DIRECTIVE\tpath=%s\tentry=%s\n", p, $0
        }
    ' "$scfg" | sanitize_forensic_stream
done

echo "[shell_profiles]"
inspect_profile_file() {
    pf="$1"
    [ -f "$pf" ] && [ -r "$pf" ] || return 0
    disp=$(strip_prefix_path "$pf")
    phash=$(sha256_file "$pf")
    printf 'PROFILE_FILE\tpath=%s\tsha256=%s\n' "$disp" "$phash"
    sanitize_forensic_stream < "$pf" | awk -v p="$disp" '
        !/^[[:space:]]*#/ && NF > 0 {
            low = tolower($0)
            if (low ~ /(curl|wget|nc |ncat|netcat|socat|\/dev\/tcp\/|base64|ld_preload|\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|bash -i|sh -i|python[0-9.]* -c|perl -e|prompt_command|alias sudo)/) {
                printf "PROFILE_ANOMALY\tpath=%s\tline=%d\tentry=%s\n", p, NR, $0
            }
        }
    '
}

inspect_profile_file "${ETC_DIR}/profile"
inspect_profile_file "${ETC_DIR}/bash.bashrc"
if [ -d "${ETC_DIR}/profile.d" ]; then
    for pf in "${ETC_DIR}/profile.d"/*; do
        [ -f "$pf" ] || continue
        inspect_profile_file "$pf"
    done
fi
for rpf in "${ROOT_PREFIX}/root/.bashrc" "${ROOT_PREFIX}/root/.profile" "${ROOT_PREFIX}/root/.bash_profile"; do
    inspect_profile_file "$rpf"
done
if [ -r "${ETC_DIR}/passwd" ]; then
    while IFS=: read -r uname _ _ _ _ homedir _; do
        [ -n "$uname" ] && [ -n "$homedir" ] || continue
        case "$homedir" in
            /root) continue ;;
        esac
        for upf in "${ROOT_PREFIX}${homedir}/.bashrc" "${ROOT_PREFIX}${homedir}/.profile" "${ROOT_PREFIX}${homedir}/.bash_profile"; do
            inspect_profile_file "$upf"
        done
    done < "${ETC_DIR}/passwd"
fi

echo "[suid_sgid]"
for sbin_dir in \
    "${ROOT_PREFIX}/tmp" \
    "${ROOT_PREFIX}/var/tmp" \
    "${ROOT_PREFIX}/dev/shm" \
    "${ROOT_PREFIX}/opt" \
    "${ROOT_PREFIX}/usr/local/bin"
do
    [ -d "$sbin_dir" ] || continue
    find "$sbin_dir" -maxdepth 4 -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | while IFS= read -r sf; do
        [ -n "$sf" ] || continue
        disp=$(strip_prefix_path "$sf")
        shash=$(sha256_file "$sf")
        smode=$(stat -c '%a' "$sf" 2>/dev/null || stat -f '%Lp' "$sf" 2>/dev/null || echo "suid")
        sowner=$(stat -c '%U:%G' "$sf" 2>/dev/null || stat -f '%Su:%Sg' "$sf" 2>/dev/null || echo "unknown")
        printf 'SUID_FILE\tpath=%s\tmode=%s\towner=%s\tsha256=%s\n' "$disp" "$smode" "$sowner" "$shash"
    done || true
done

# ---------------------------------------------------------------------------
# 6. container_diffs
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:container_diffs==="
if [ -n "$ROOT_PREFIX" ]; then
    if [ -d "${ROOT_PREFIX}/containers/changes" ]; then
        for cj in "${ROOT_PREFIX}/containers/changes"/*.json; do
            [ -f "$cj" ] && [ -r "$cj" ] || continue
            cname=$(basename "$cj" .json)
            printf '[container=%s format=docker_changes_json]\n' "$cname"
            sanitize_forensic_stream < "$cj"
            printf '\n'
        done
    fi
    if [ -r "${ROOT_PREFIX}/containers/diffs.txt" ]; then
        sanitize_forensic_stream < "${ROOT_PREFIX}/containers/diffs.txt"
    fi
fi

# ---------------------------------------------------------------------------
# 7. auth_timeline
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:auth_timeline==="
echo "[auth_events]"
emit_auth_log() {
    af="$1"
    [ -f "$af" ] && [ -r "$af" ] || return 0
    awk '
        /(sshd|sudo|useradd|usermod|userdel|groupadd|passwd|chpasswd|su\[)/ { print }
    ' "$af" | tail -n 500 | sanitize_forensic_stream
}

auth_emitted=0
for cand_auth in "${VAR_DIR}/log/auth.log" "${VAR_DIR}/log/secure"; do
    if [ -f "$cand_auth" ] && [ -r "$cand_auth" ]; then
        emit_auth_log "$cand_auth"
        auth_emitted=1
    fi
done
if [ "$auth_emitted" -eq 0 ] && [ -z "$ROOT_PREFIX" ] && command -v journalctl >/dev/null 2>&1; then
    journalctl -n 500 --no-pager -o short-iso 2>/dev/null | awk '
        /(sshd|sudo|useradd|usermod|userdel|groupadd|passwd|chpasswd)/ { print }
    ' | sanitize_forensic_stream || true
fi

echo "[last_logins]"
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${VAR_DIR}/log/last.txt" ]; then
        cat "${VAR_DIR}/log/last.txt"
    fi
    if [ -r "${VAR_DIR}/log/lastb.txt" ]; then
        cat "${VAR_DIR}/log/lastb.txt"
    fi
else
    if command -v last >/dev/null 2>&1; then
        last -n 40 2>/dev/null || true
    fi
    if command -v lastb >/dev/null 2>&1; then
        lastb -n 40 2>/dev/null || true
    fi
fi

echo "[file_timestamps]"
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/forensics/file_timestamps.tsv" ]; then
    cat "${ROOT_PREFIX}/forensics/file_timestamps.tsv"
fi
for crit_rel in \
    "/etc/passwd" \
    "/etc/shadow" \
    "/etc/sudoers" \
    "/etc/ld.so.preload" \
    "/etc/crontab" \
    "/etc/ssh/sshd_config"
do
    stat_macb_line "${ROOT_PREFIX}${crit_rel}" "$crit_rel"
done
if [ -f "${ROOT_PREFIX}/root/.ssh/authorized_keys" ]; then
    stat_macb_line "${ROOT_PREFIX}/root/.ssh/authorized_keys" "/root/.ssh/authorized_keys"
fi
if [ -r "${ETC_DIR}/passwd" ]; then
    while IFS=: read -r uname _ _ _ _ homedir _; do
        [ -n "$uname" ] && [ -n "$homedir" ] || continue
        case "$homedir" in
            /root) continue ;;
        esac
        ak_p="${ROOT_PREFIX}${homedir}/.ssh/authorized_keys"
        if [ -f "$ak_p" ]; then
            stat_macb_line "$ak_p" "${homedir}/.ssh/authorized_keys"
        fi
    done < "${ETC_DIR}/passwd"
fi

COMPLETED_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "$STARTED_UTC")
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/meta/completed_at" ]; then
    COMPLETED_UTC=$(head -n 1 "${ROOT_PREFIX}/meta/completed_at" | tr -d '\r\n')
fi
echo "===KYUU_FORENSIC:meta_end==="
echo "completed_at=${COMPLETED_UTC}"
echo "===KYUU_FORENSIC:end==="
