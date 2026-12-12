#!/bin/sh
# KYUU — Read-Only Host DFIR & Forensic Evidence Collector
# SPDX-License-Identifier: Apache-2.0
#
# Security contract:
#   - Strictly read-only: performs ZERO filesystem writes, ZERO service/process
#     mutations, ZERO outbound network calls, and ZERO active probing.
#   - Ignores SSH_ORIGINAL_COMMAND completely when invoked via SSH forced command.
#   - Strips/redacts inline secret values, private keys, and tokens before stdout.
#   - Chat UI SQLite databases are the one binary exception: a bounded, encoded
#     copy is streamed for read-only analysis by the collector, which keeps only
#     non-secret fields and never stores the copy in evidence.

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

COLLECTOR_VERSION="1.0.0"
ROOT_PREFIX=""
AI_DB_CAP=67108864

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
            --ai-db-cap)
                if [ "$#" -lt 2 ]; then
                    echo "error: --ai-db-cap requires a byte count" >&2
                    exit 2
                fi
                case "$2" in
                    ''|*[!0-9]*)
                        echo "error: --ai-db-cap requires a byte count" >&2
                        exit 2
                        ;;
                esac
                AI_DB_CAP="$2"
                shift 2
                ;;
            --help|-h)
                echo "Usage: kyuu-forensic-collect.sh [--fixture-root DIR] [--ai-db-cap BYTES]"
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

# ---------------------------------------------------------------------------
# 8. ai_services
#    Self-hosted chat UI (Open WebUI-style) and LLM gateway (LiteLLM-style)
#    artifacts. Every read is bounded. Environment values are reduced to
#    paths, flags, DSN schemes, or "set". Gateway configs are redacted before
#    output; chat UI databases are streamed as encoded copies (see header).
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:ai_services==="
AI_TAB=$(printf '\t')
AI_NL='
'
AI_SHIP_BUDGET=16777216
AI_TEXT_CAP=262144
AI_JSON_CAP=65536
AI_ROW_LIMIT=200
AI_ROW_TEXT_CAP=16384
AI_BUDGET_LEFT=$AI_SHIP_BUDGET
AI_SEEN="|"
AI_DB_SEQ=0
AI_CFG_SEQ=0
AI_PROC_COUNT=0
AI_CTR_COUNT=0

AI_HEAD_C=0
if printf 'ab' | head -c 1 >/dev/null 2>&1; then
    AI_HEAD_C=1
fi
AI_ENCODER="none"
if printf 'ab' | base64 >/dev/null 2>&1; then
    AI_ENCODER="base64"
elif printf 'ab' | openssl base64 >/dev/null 2>&1; then
    AI_ENCODER="openssl"
elif printf 'ab' | od -An -v -tx1 >/dev/null 2>&1; then
    AI_ENCODER="hex"
fi
AI_GZIP=0
if printf 'ab' | gzip -c >/dev/null 2>&1; then
    AI_GZIP=1
fi
AI_SQLITE=0
if command -v sqlite3 >/dev/null 2>&1; then
    AI_SQLITE=1
fi

ai_clean() {
    printf '%s' "$1" | tr '\t\r\n' '   ' | cut -c 1-512
}

ai_head() {
    if [ "$AI_HEAD_C" = "1" ]; then
        head -c "$1" "$2" 2>/dev/null || true
    else
        head -n 4000 "$2" 2>/dev/null || true
    fi
}

ai_stat() {
    ai_st=$(stat -c '%s %Y %d:%i' "$1" 2>/dev/null || true)
    case "$ai_st" in
        [0-9]*\ [0-9]*\ [0-9]*)
            printf '%s' "$ai_st"
            return 0
            ;;
    esac
    ai_st=$(stat -f '%z %m %d:%i' "$1" 2>/dev/null || true)
    case "$ai_st" in
        [0-9]*\ [0-9]*\ [0-9]*)
            printf '%s' "$ai_st"
            ;;
    esac
    return 0
}

ai_env_filter() {
    awk -v src="$1" '
    {
        eq = index($0, "=")
        if (eq < 2) next
        name = substr($0, 1, eq - 1)
        val = substr($0, eq + 1)
        if (name ~ /^(DATA_DIR|CONFIG_FILE_PATH|WORKER_CONFIG|GCS_PATH_SERVICE_ACCOUNT|GOOGLE_APPLICATION_CREDENTIALS)$/) {
            out = "set"
            if (length(val) <= 256 && val ~ /^\/[A-Za-z0-9._\/@+-]*$/) out = val
        } else if (name ~ /^(STORE_MODEL_IN_DB|WEBUI_AUTH|ENABLE_SIGNUP)$/) {
            out = tolower(val)
            if (out !~ /^(true|false|1|0|yes|no|on|off)$/) out = "set"
        } else if (name == "DATABASE_URL") {
            out = "set"
            if (match(val, /^[A-Za-z][A-Za-z0-9+.-]*:/)) out = "scheme:" tolower(substr(val, 1, RLENGTH - 1))
        } else if (name ~ /^(LITELLM_MASTER_KEY|LITELLM_SALT_KEY|WEBUI_SECRET_KEY)$/) {
            out = "set"
            if (val == "") out = "empty"
        } else {
            next
        }
        if ((name SUBSEP out) in seen) next
        seen[name SUBSEP out] = 1
        printf "AI_ENV\tsource=%s\tname=%s\tvalue=%s\n", src, name, out
    }'
}

ai_docker_env() {
    awk '
    {
        s = $0
        while (match(s, /"[A-Z_][A-Z0-9_]*=[^"]*"/)) {
            print substr(s, RSTART + 1, RLENGTH - 2)
            s = substr(s, RSTART + RLENGTH)
        }
    }'
}

ai_docker_mounts() {
    tr ',' '\n' | awk '
    {
        if (match($0, /"Source":"[^"]*"/)) src = substr($0, RSTART + 10, RLENGTH - 11)
        if (match($0, /"Destination":"[^"]*"/)) {
            dst = substr($0, RSTART + 15, RLENGTH - 16)
            if (src != "") printf "%s\t%s\n", src, dst
            src = ""
        }
    }'
}

# ai_redact_config removes values stored under secret-like keys in YAML and
# JSON text, including YAML block scalars, while keeping endpoints, paths, and
# environment references. It runs before sanitize_forensic_stream so redacted
# values stay quoted and the YAML still parses.
ai_redact_config() {
    awk '
    function secretish(k,    lk) {
        lk = tolower(k)
        if (lk ~ /(_url|_uri|_base|_file|_path|_type|_name|_id|_format|_model|_region|_version|_mode)$/) return 0
        if (lk ~ /^(url|uri|file|path|type|model|name|mode|audience|custom_auth)$/) return 0
        return (lk ~ /(key|token|secret|password|passwd|pwd|credential|auth|cookie|salt|dsn|private|session|signature|bearer)/)
    }
    BEGIN { sblk = 0; sblk_ind = 0 }
    {
        line = $0
        if (sblk) {
            if (line ~ /^[ \t]*$/) {
                next
            }
            match(line, /^[ \t]*/)
            if (RLENGTH > sblk_ind) {
                next
            }
            sblk = 0
        }
        out = ""
        rest = line
        while (match(rest, /"[A-Za-z0-9_.-]+"[ \t]*:[ \t]*"[^"]*"/)) {
            pre = substr(rest, 1, RSTART - 1)
            seg = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            k = substr(seg, 2)
            k = substr(k, 1, index(k, "\"") - 1)
            if (secretish(k) && seg !~ /\[REDACTED/) {
                seg = substr(seg, 1, index(seg, ":")) " \"[REDACTED_BY_COLLECTOR]\""
            }
            out = out pre seg
        }
        line = out rest
        out = ""
        rest = line
        while (match(rest, /[{,][ \t]*[A-Za-z0-9_.-]+[ \t]*:[ \t]*[^,{}" \t][^,{}]*/)) {
            pre = substr(rest, 1, RSTART - 1)
            seg = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            k = substr(seg, 2)
            sub(/^[ \t]*/, "", k)
            k = substr(k, 1, index(k, ":") - 1)
            sub(/[ \t]*$/, "", k)
            if (secretish(k) && seg !~ /\[REDACTED/ && seg !~ /:[ \t]*os\.environ\//) {
                seg = substr(seg, 1, index(seg, ":")) " \"[REDACTED_BY_COLLECTOR]\""
            }
            out = out pre seg
        }
        line = out rest
        if (match(line, /^[ \t]*(-[ \t]+)?["'\'']?[A-Za-z0-9_.-]+["'\'']?[ \t]*:[ \t]*/)) {
            head = substr(line, 1, RLENGTH)
            val = substr(line, RLENGTH + 1)
            k = head
            sub(/^[ \t]*(-[ \t]+)?["'\'']?/, "", k)
            sub(/["'\'']?[ \t]*:[ \t]*$/, "", k)
            if (val != "" && secretish(k) && val ~ /^[|>]/) {
                sblk = 1
                match(line, /^[ \t]*(-[ \t]+)?/)
                sblk_ind = RLENGTH
                line = head "\"[REDACTED_BY_COLLECTOR]\""
            } else if (val != "" && secretish(k) && val !~ /^(os\.environ\/|["'\'']?\{|["'\'']?\[REDACTED|#)/) {
                line = head "\"[REDACTED_BY_COLLECTOR]\""
            }
        }
        print line
    }'
}

ai_encode() {
    case "$AI_ENCODER" in
        base64) base64 2>/dev/null || true ;;
        openssl) openssl base64 2>/dev/null || true ;;
        hex) od -An -v -tx1 2>/dev/null || true ;;
    esac
}

ai_pick_encoding() {
    ape_base="base64"
    if [ "$AI_ENCODER" = "hex" ]; then
        ape_base="hex"
    fi
    if [ "$AI_GZIP" = "1" ]; then
        printf 'gzip+%s' "$ape_base"
    else
        printf '%s' "$ape_base"
    fi
}

# ai_encoded_size FILE ENCODING SIZE prints an upper bound of the encoded bytes.
ai_encoded_size() {
    aes_n="$3"
    case "$2" in
        gzip+*)
            aes_n=$(head -c "$AI_DB_CAP" "$1" 2>/dev/null | gzip -c 2>/dev/null | wc -c 2>/dev/null || true)
            aes_n=$(printf '%s' "$aes_n" | tr -d ' \t\r\n')
            ;;
    esac
    case "$aes_n" in
        ''|*[!0-9]*) aes_n=0 ;;
    esac
    if [ "$aes_n" -gt "$AI_DB_CAP" ]; then
        aes_n=$AI_DB_CAP
    fi
    case "$2" in
        *hex) printf '%s' $((aes_n * 3 + aes_n / 16 + 64)) ;;
        *) printf '%s' $(((aes_n + 2) / 3 * 4 + aes_n / 48 + 64)) ;;
    esac
}

ai_ship() {
    case "$2" in
        gzip+*) head -c "$AI_DB_CAP" "$1" 2>/dev/null | gzip -c 2>/dev/null | ai_encode || true ;;
        *) head -c "$AI_DB_CAP" "$1" 2>/dev/null | ai_encode || true ;;
    esac
    printf '\n'
}

# ai_sqlite_rows emits hex-encoded, row- and size-capped tool/function/user rows
# through an immutable read-only sqlite3 open when the database is not shipped.
ai_sqlite_rows() {
    asr_db="$1"
    asr_id="$2"
    case "$asr_db" in
        *[!A-Za-z0-9._/@+-]*)
            printf 'AI_NOTE\tid=%s\tnote=sqlite3_path_unsupported\n' "$asr_id"
            return 0
            ;;
    esac
    asr_uri="file:${asr_db}?immutable=1"
    printf 'AI_NOTE\tid=%s\tnote=sqlite3_rows\n' "$asr_id"
    sqlite3 -readonly -batch -noheader -separator "$AI_TAB" "$asr_uri" \
        "SELECT 'AI_ROW', '${asr_id}', 'user', hex(substr(id,1,256)), hex(substr(email,1,320)), hex(substr(role,1,32)) FROM \"user\" LIMIT 5000;" 2>/dev/null || true
    sqlite3 -readonly -batch -noheader -separator "$AI_TAB" "$asr_uri" \
        "SELECT 'AI_ROW', '${asr_id}', 'tool', hex(substr(id,1,256)), hex(substr(user_id,1,256)), hex(substr(name,1,256)), hex('tool'), hex(substr(CAST(created_at AS TEXT),1,64)), length(CAST(content AS BLOB)), hex(substr(content,1,${AI_ROW_TEXT_CAP})), hex('1') FROM \"tool\" ORDER BY created_at DESC LIMIT ${AI_ROW_LIMIT};" 2>/dev/null || true
    sqlite3 -readonly -batch -noheader -separator "$AI_TAB" "$asr_uri" \
        "SELECT 'AI_ROW', '${asr_id}', 'tool_specs', hex(substr(id,1,256)), length(specs), hex(substr(specs,1,${AI_ROW_TEXT_CAP})) FROM \"tool\" ORDER BY created_at DESC LIMIT ${AI_ROW_LIMIT};" 2>/dev/null || true
    sqlite3 -readonly -batch -noheader -separator "$AI_TAB" "$asr_uri" \
        "SELECT 'AI_ROW', '${asr_id}', 'function', hex(substr(id,1,256)), hex(substr(user_id,1,256)), hex(substr(name,1,256)), hex(substr(type,1,32)), hex(substr(CAST(created_at AS TEXT),1,64)), length(CAST(content AS BLOB)), hex(substr(content,1,${AI_ROW_TEXT_CAP})), hex(substr(CAST(is_active AS TEXT),1,8)) FROM \"function\" ORDER BY created_at DESC LIMIT ${AI_ROW_LIMIT};" 2>/dev/null || true
    return 0
}

ai_emit_db() {
    adb_real="$1"
    adb_svc="$2"
    [ -f "$adb_real" ] || return 0
    adb_st=$(ai_stat "$adb_real")
    adb_size=""
    adb_mtime="0"
    adb_key="path:${adb_real}"
    if [ -n "$adb_st" ]; then
        adb_size=${adb_st%% *}
        adb_rest=${adb_st#* }
        adb_mtime=${adb_rest%% *}
        adb_key=${adb_rest#* }
    fi
    case "$AI_SEEN" in
        *"|db:${adb_key}|"*) return 0 ;;
    esac
    AI_SEEN="${AI_SEEN}db:${adb_key}|"
    AI_DB_SEQ=$((AI_DB_SEQ + 1))
    adb_id="d${AI_DB_SEQ}"
    adb_disp=$(ai_clean "$(strip_prefix_path "$adb_real")")
    adb_status="shipped"
    adb_enc="none"
    adb_hash="skipped"
    adb_wal=0
    adb_wal_real="${adb_real}-wal"
    case "$adb_size" in
        ''|*[!0-9]*)
            adb_size=0
            adb_status="unreadable"
            ;;
    esac
    if [ -L "$adb_real" ]; then
        adb_status="symlink_skipped"
    elif [ ! -r "$adb_real" ]; then
        adb_status="unreadable"
    elif [ "$adb_status" = "shipped" ] && [ "$AI_HEAD_C" != "1" ]; then
        adb_status="no_bounded_reader"
    elif [ "$adb_status" = "shipped" ] && [ "$(ai_head 15 "$adb_real")" != "SQLite format 3" ]; then
        adb_status="not_sqlite"
    fi
    if [ "$adb_status" = "shipped" ] && [ "$adb_size" -gt "$AI_DB_CAP" ]; then
        adb_status="too_large"
    fi
    if [ "$adb_status" = "shipped" ] && [ "$AI_ENCODER" = "none" ]; then
        adb_status="no_encoder"
    fi
    case "$adb_status" in
        shipped|too_large|no_encoder|no_bounded_reader)
            if [ "$adb_size" -le "$AI_DB_CAP" ]; then
                adb_hash=$(sha256_file "$adb_real")
            fi
            if [ -f "$adb_wal_real" ] && [ ! -L "$adb_wal_real" ] && [ -r "$adb_wal_real" ]; then
                adb_wst=$(ai_stat "$adb_wal_real")
                adb_wal=${adb_wst%% *}
                case "$adb_wal" in
                    ''|*[!0-9]*) adb_wal=0 ;;
                esac
            fi
            ;;
    esac
    if [ "$adb_status" = "shipped" ]; then
        adb_enc=$(ai_pick_encoding)
        adb_need=$(ai_encoded_size "$adb_real" "$adb_enc" "$adb_size")
        if [ "$adb_need" -gt "$AI_BUDGET_LEFT" ]; then
            adb_status="over_budget"
            adb_enc="none"
        else
            AI_BUDGET_LEFT=$((AI_BUDGET_LEFT - adb_need))
        fi
    fi
    printf 'AI_DB\tid=%s\tservice=%s\tpath=%s\tsize=%s\tmtime=%s\tsha256=%s\twal_size=%s\tstatus=%s\tencoding=%s\n' \
        "$adb_id" "$adb_svc" "$adb_disp" "$adb_size" "$adb_mtime" "$adb_hash" "$adb_wal" "$adb_status" "$adb_enc"
    if [ "$adb_status" = "shipped" ]; then
        printf 'AI_BLOB_BEGIN\tid=%s\tpart=main\tencoding=%s\n' "$adb_id" "$adb_enc"
        ai_ship "$adb_real" "$adb_enc"
        printf 'AI_BLOB_END\tid=%s\tpart=main\n' "$adb_id"
        if [ "$adb_wal" -gt 0 ] && [ "$adb_wal" -le "$AI_DB_CAP" ]; then
            adb_wneed=$(ai_encoded_size "$adb_wal_real" "$adb_enc" "$adb_wal")
            if [ "$adb_wneed" -le "$AI_BUDGET_LEFT" ]; then
                AI_BUDGET_LEFT=$((AI_BUDGET_LEFT - adb_wneed))
                printf 'AI_BLOB_BEGIN\tid=%s\tpart=wal\tencoding=%s\n' "$adb_id" "$adb_enc"
                ai_ship "$adb_wal_real" "$adb_enc"
                printf 'AI_BLOB_END\tid=%s\tpart=wal\n' "$adb_id"
            else
                printf 'AI_NOTE\tid=%s\tnote=wal_over_budget\n' "$adb_id"
            fi
        elif [ "$adb_wal" -gt 0 ]; then
            printf 'AI_NOTE\tid=%s\tnote=wal_too_large\n' "$adb_id"
        fi
    elif [ "$AI_SQLITE" = "1" ]; then
        case "$adb_status" in
            too_large|over_budget|no_encoder|no_bounded_reader)
                ai_sqlite_rows "$adb_real" "$adb_id"
                ;;
        esac
    fi
    return 0
}

ai_emit_credcfg() {
    acc_real="$1"
    [ -f "$acc_real" ] && [ -r "$acc_real" ] || return 0
    [ ! -L "$acc_real" ] || return 0
    acc_st=$(ai_stat "$acc_real")
    acc_key="path:${acc_real}"
    if [ -n "$acc_st" ]; then
        acc_key=${acc_st#* }
        acc_key=${acc_key#* }
    fi
    case "$AI_SEEN" in
        *"|cred:${acc_key}|"*) return 0 ;;
    esac
    AI_SEEN="${AI_SEEN}cred:${acc_key}|"
    acc_disp=$(ai_clean "$(strip_prefix_path "$acc_real")")
    ai_head "$AI_JSON_CAP" "$acc_real" | awk -v p="$acc_disp" '
        function grab(name,    re, v) {
            re = "\"" name "\"[ \t]*:[ \t]*\"[^\"]*\""
            if (match(s, re)) {
                v = substr(s, RSTART, RLENGTH)
                sub(/^"[^"]*"[ \t]*:[ \t]*"/, "", v)
                sub(/"$/, "", v)
                gsub(/[\t\r\n]/, " ", v)
                return substr(v, 1, 512)
            }
            return ""
        }
        { s = s " " $0 }
        END {
            kind = "other"
            if (s ~ /"type"[ \t]*:[ \t]*"external_account"/) kind = "external_account"
            else if (s ~ /"type"[ \t]*:[ \t]*"service_account"/) kind = "service_account"
            pk = "false"
            if (index(s, "\"private_key\"") > 0) pk = "true"
            printf "AI_CREDCFG\tpath=%s\tkind=%s\texchange_url=%s\tsource_file=%s\tsource_url=%s\timpersonation_url=%s\tpem_present=%s\n", p, kind, grab("token_url"), grab("file"), grab("url"), grab("service_account_impersonation_url"), pk
        }' | sanitize_forensic_stream || true
    return 0
}

ai_emit_config() {
    acf_real="$1"
    acf_root="$2"
    [ -f "$acf_real" ] || return 0
    acf_st=$(ai_stat "$acf_real")
    acf_size=""
    acf_mtime="0"
    acf_key="path:${acf_real}"
    if [ -n "$acf_st" ]; then
        acf_size=${acf_st%% *}
        acf_rest=${acf_st#* }
        acf_mtime=${acf_rest%% *}
        acf_key=${acf_rest#* }
    fi
    case "$AI_SEEN" in
        *"|cfg:${acf_key}|"*) return 0 ;;
    esac
    AI_SEEN="${AI_SEEN}cfg:${acf_key}|"
    AI_CFG_SEQ=$((AI_CFG_SEQ + 1))
    acf_id="c${AI_CFG_SEQ}"
    acf_disp=$(ai_clean "$(strip_prefix_path "$acf_real")")
    acf_status="shipped"
    acf_hash="skipped"
    case "$acf_size" in
        ''|*[!0-9]*)
            acf_size=0
            acf_status="unreadable"
            ;;
    esac
    if [ -L "$acf_real" ]; then
        acf_status="symlink_skipped"
    elif [ ! -r "$acf_real" ]; then
        acf_status="unreadable"
    else
        case "$acf_real" in
            *.yaml|*.yml|*.json|*.YAML|*.YML|*.JSON) ;;
            *) acf_status="unsupported_type" ;;
        esac
    fi
    if [ "$acf_status" = "shipped" ]; then
        if ! ai_head "$AI_TEXT_CAP" "$acf_real" | grep -q -e 'model_list' -e 'litellm_settings' -e 'general_settings' -e 'mcp_servers' -e 'guardrails'; then
            acf_status="not_gateway_config"
        elif [ "$acf_size" -gt "$AI_TEXT_CAP" ]; then
            acf_status="truncated"
        fi
    fi
    case "$acf_status" in
        shipped|truncated)
            if [ "$acf_size" -le "$AI_DB_CAP" ]; then
                acf_hash=$(sha256_file "$acf_real")
            fi
            ;;
    esac
    printf 'AI_CONFIG\tid=%s\tservice=llm_gateway\tpath=%s\tsize=%s\tmtime=%s\tsha256=%s\tstatus=%s\n' \
        "$acf_id" "$acf_disp" "$acf_size" "$acf_mtime" "$acf_hash" "$acf_status"
    case "$acf_status" in
        shipped|truncated) ;;
        *) return 0 ;;
    esac
    ai_head "$AI_TEXT_CAP" "$acf_real" | ai_redact_config | sanitize_forensic_stream | \
        awk -v id="$acf_id" '{ printf "AI_CFG\t%s\t%s\n", id, $0 }' || true
    acf_refs=$(ai_head "$AI_TEXT_CAP" "$acf_real" | awk '
        {
            if (match($0, /(gcs_path_service_account|GCS_PATH_SERVICE_ACCOUNT|GOOGLE_APPLICATION_CREDENTIALS|google_application_credentials)["'\'']?[ \t]*:[ \t]*["'\'']?\/[A-Za-z0-9._\/@+-]+/)) {
                seg = substr($0, RSTART, RLENGTH)
                sub(/^[^\/]*/, "", seg)
                print seg
                n++
                if (n >= 8) exit
            }
        }' || true)
    set -f
    acf_ifs=$IFS
    IFS=$AI_NL
    for acf_ref in $acf_refs; do
        IFS=$acf_ifs
        ai_emit_credcfg "${acf_root}${acf_ref}"
        IFS=$AI_NL
    done
    IFS=$acf_ifs
    set +f
    return 0
}

ai_handle_process() {
    ahp_dir="$1"
    ahp_pid="$2"
    ahp_svc="$3"
    ahp_root="${ahp_dir}/root"
    printf 'AI_PROC\tpid=%s\tservice=%s\n' "$ahp_pid" "$ahp_svc"
    ahp_env=""
    if [ -r "${ahp_dir}/environ" ]; then
        ahp_env=$(ai_head "$AI_JSON_CAP" "${ahp_dir}/environ" | tr '\000' '\n' | ai_env_filter "pid:${ahp_pid}" || true)
        if [ -n "$ahp_env" ]; then
            printf '%s\n' "$ahp_env"
        fi
    fi
    if [ "$ahp_svc" = "chat_ui" ]; then
        ahp_data=$(printf '%s\n' "$ahp_env" | awk -F'\t' '$3 == "name=DATA_DIR" { v = $4; sub(/^value=/, "", v); if (v ~ /^\//) print v; exit }' || true)
        if [ -n "$ahp_data" ]; then
            ai_emit_db "${ahp_root}${ahp_data}/webui.db" "chat_ui"
        fi
        ai_emit_db "${ahp_root}/app/backend/data/webui.db" "chat_ui"
        return 0
    fi
    ahp_arg=$(ai_head 4096 "${ahp_dir}/cmdline" | tr '\000' '\n' | awk '
        p == 1 { print; exit }
        $0 == "--config" || $0 == "-c" { p = 1; next }
        /^--config=/ { sub(/^--config=/, ""); print; exit }' || true)
    case "$ahp_arg" in
        '') ;;
        /*) ai_emit_config "${ahp_root}${ahp_arg}" "$ahp_root" ;;
        *) ai_emit_config "${ahp_dir}/cwd/${ahp_arg}" "$ahp_root" ;;
    esac
    ahp_cfgenv=$(printf '%s\n' "$ahp_env" | awk -F'\t' '($3 == "name=CONFIG_FILE_PATH" || $3 == "name=WORKER_CONFIG") { v = $4; sub(/^value=/, "", v); if (v ~ /^\//) print v; exit }' || true)
    if [ -n "$ahp_cfgenv" ]; then
        ai_emit_config "${ahp_root}${ahp_cfgenv}" "$ahp_root"
    fi
    ai_emit_config "${ahp_root}/app/config.yaml" "$ahp_root"
    ai_emit_config "${ahp_root}/app/proxy_server_config.yaml" "$ahp_root"
    ahp_creds=$(printf '%s\n' "$ahp_env" | awk -F'\t' '($3 == "name=GCS_PATH_SERVICE_ACCOUNT" || $3 == "name=GOOGLE_APPLICATION_CREDENTIALS") { v = $4; sub(/^value=/, "", v); if (v ~ /^\//) print v }' || true)
    set -f
    ahp_ifs=$IFS
    IFS=$AI_NL
    for ahp_cred in $ahp_creds; do
        IFS=$ahp_ifs
        ai_emit_credcfg "${ahp_root}${ahp_cred}"
        IFS=$AI_NL
    done
    IFS=$ahp_ifs
    set +f
    return 0
}

printf 'AI_SCAN\tversion=1\tdb_cap=%s\tbudget=%s\tencoder=%s\tgzip=%s\tsqlite3=%s\thead_c=%s\n' \
    "$AI_DB_CAP" "$AI_SHIP_BUDGET" "$AI_ENCODER" "$AI_GZIP" "$AI_SQLITE" "$AI_HEAD_C"

if [ -d "$PROC_DIR" ]; then
    for ai_pdir in "$PROC_DIR"/[0-9]*; do
        [ -d "$ai_pdir" ] || continue
        [ "$AI_PROC_COUNT" -lt 32 ] || break
        ai_pid=${ai_pdir##*/}
        case "$ai_pid" in
            *[!0-9]*) continue ;;
        esac
        [ -r "${ai_pdir}/cmdline" ] || continue
        ai_cmd=$(ai_head 4096 "${ai_pdir}/cmdline" | tr '\000\t\r\n' '    ' || true)
        ai_svc=""
        case "$ai_cmd" in
            *open-webui*|*open_webui*) ai_svc="chat_ui" ;;
            *litellm*) ai_svc="llm_gateway" ;;
        esac
        [ -n "$ai_svc" ] || continue
        AI_PROC_COUNT=$((AI_PROC_COUNT + 1))
        ai_handle_process "$ai_pdir" "$ai_pid" "$ai_svc"
    done
fi

for ai_cfgv2 in "${VAR_DIR}/lib/docker/containers"/*/config.v2.json; do
    [ -f "$ai_cfgv2" ] && [ -r "$ai_cfgv2" ] || continue
    [ "$AI_CTR_COUNT" -lt 256 ] || break
    AI_CTR_COUNT=$((AI_CTR_COUNT + 1))
    ai_csvc=""
    if ai_head 1048576 "$ai_cfgv2" | grep -i -q -e 'open-webui' -e 'open_webui'; then
        ai_csvc="chat_ui"
    elif ai_head 1048576 "$ai_cfgv2" | grep -i -q -e 'litellm'; then
        ai_csvc="llm_gateway"
    fi
    [ -n "$ai_csvc" ] || continue
    ai_cid=${ai_cfgv2%/config.v2.json}
    ai_cid=${ai_cid##*/}
    ai_cid=$(ai_clean "$ai_cid" | cut -c 1-12)
    printf 'AI_CONTAINER\tid=%s\tservice=%s\n' "$ai_cid" "$ai_csvc"
    ai_cenv=$(ai_head 1048576 "$ai_cfgv2" | ai_docker_env | ai_env_filter "container:${ai_cid}" || true)
    if [ -n "$ai_cenv" ]; then
        printf '%s\n' "$ai_cenv"
    fi
    ai_mounts=$(ai_head 1048576 "$ai_cfgv2" | ai_docker_mounts | head -n 64 || true)
    set -f
    ai_ifs=$IFS
    IFS=$AI_NL
    for ai_m in $ai_mounts; do
        IFS=$ai_ifs
        ai_msrc=${ai_m%%"$AI_TAB"*}
        ai_mdst=${ai_m#*"$AI_TAB"}
        case "$ai_msrc" in
            /*)
                printf 'AI_MOUNT\tcontainer=%s\tsource=%s\tdest=%s\n' "$ai_cid" "$(ai_clean "$ai_msrc")" "$(ai_clean "$ai_mdst")"
                if [ "$ai_csvc" = "chat_ui" ]; then
                    case "$ai_msrc" in
                        */webui.db) ai_emit_db "${ROOT_PREFIX}${ai_msrc}" "chat_ui" ;;
                        *) ai_emit_db "${ROOT_PREFIX}${ai_msrc}/webui.db" "chat_ui" ;;
                    esac
                else
                    case "$ai_msrc" in
                        *.yaml|*.yml) ai_emit_config "${ROOT_PREFIX}${ai_msrc}" "$ROOT_PREFIX" ;;
                        *) ai_emit_config "${ROOT_PREFIX}${ai_msrc}/config.yaml" "$ROOT_PREFIX" ;;
                    esac
                fi
                ;;
        esac
        IFS=$AI_NL
    done
    IFS=$ai_ifs
    set +f
done

for ai_dbp in \
    "${ROOT_PREFIX}/app/backend/data/webui.db" \
    "${VAR_DIR}/lib/docker/volumes"/*/_data/webui.db \
    "${VAR_DIR}/lib/containers/storage/volumes"/*/_data/webui.db \
    "${ROOT_PREFIX}/opt"/*/data/webui.db \
    "${ROOT_PREFIX}/opt"/*/backend/data/webui.db \
    "${ROOT_PREFIX}/usr/local/lib"/python3*/site-packages/open_webui/data/webui.db \
    "${ROOT_PREFIX}/usr/lib"/python3*/site-packages/open_webui/data/webui.db
do
    [ -f "$ai_dbp" ] || continue
    ai_emit_db "$ai_dbp" "chat_ui"
done
if [ -r "${ETC_DIR}/passwd" ]; then
    while IFS=: read -r _ _ _ _ _ ai_home _; do
        case "$ai_home" in
            /|/dev*|/proc*|/sys*|/bin|/sbin|/usr/bin|/usr/sbin|/nonexistent*) continue ;;
            /*) ;;
            *) continue ;;
        esac
        for ai_dbp in \
            "${ROOT_PREFIX}${ai_home}/.local/share/containers/storage/volumes"/*/_data/webui.db \
            "${ROOT_PREFIX}${ai_home}/.local/share/docker/volumes"/*/_data/webui.db \
            "${ROOT_PREFIX}${ai_home}/.local/lib"/python3*/site-packages/open_webui/data/webui.db
        do
            [ -f "$ai_dbp" ] || continue
            ai_emit_db "$ai_dbp" "chat_ui"
        done
    done < "${ETC_DIR}/passwd"
fi
for ai_cfp in \
    "${ROOT_PREFIX}/app/config.yaml" \
    "${ROOT_PREFIX}/app/proxy_server_config.yaml" \
    "${ETC_DIR}/litellm/config.yaml" \
    "${ROOT_PREFIX}/opt/litellm/config.yaml" \
    "${ROOT_PREFIX}/srv/litellm/config.yaml"
do
    [ -f "$ai_cfp" ] || continue
    ai_emit_config "$ai_cfp" "$ROOT_PREFIX"
done
printf 'AI_END\tbudget_left=%s\n' "$AI_BUDGET_LEFT"

COMPLETED_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "$STARTED_UTC")
if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/meta/completed_at" ]; then
    COMPLETED_UTC=$(head -n 1 "${ROOT_PREFIX}/meta/completed_at" | tr -d '\r\n')
fi
echo "===KYUU_FORENSIC:meta_end==="
echo "completed_at=${COMPLETED_UTC}"
echo "===KYUU_FORENSIC:end==="
