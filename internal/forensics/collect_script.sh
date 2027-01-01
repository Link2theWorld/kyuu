#!/bin/sh
# KYUU — Read-Only Host DFIR & Forensic Evidence Collector
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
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
    # A file that is mostly holes takes no room, and reading it takes hours. Everybody can leave one in /tmp.
    size_f=$(stat -L -c '%s' "$target_f" 2>/dev/null || stat -L -f '%z' "$target_f" 2>/dev/null || echo 0)
    if [ "$size_f" -ge 1000000000 ]; then
        echo "unavailable"
        return 0
    fi
    # Without the name of the file: a backslash in it puts one before the digest.
    out_h=""
    if command -v sha256sum >/dev/null 2>&1; then
        out_h=$(sha256sum 2>/dev/null < "$target_f" | awk '{print $1}' || true)
    elif command -v shasum >/dev/null 2>&1; then
        out_h=$(shasum -a 256 2>/dev/null < "$target_f" | awk '{print $1}' || true)
    elif command -v openssl >/dev/null 2>&1; then
        out_h=$(openssl dgst -sha256 2>/dev/null < "$target_f" | awk '{print $NF}' || true)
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
        # 0. Redact private keys: a whole one on one line, or else its header, each long run of its letters and
        #    digits, and the short line after the long ones. Everything else stays: with a header in a crontab or in
        #    the log, anybody could hide a command, or what others did later.
        gsub(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[A-Za-z0-9+\/=\\[:space:]]*-----END [A-Z0-9 ]*PRIVATE KEY-----/, "[REDACTED_PRIVATE_KEY_BY_COLLECTOR]", line)
        begins = gsub(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/, "[REDACTED_PRIVATE_KEY_BY_COLLECTOR]", line)
        if (begins || in_pem) {
            tail = in_pem == 2 && line ~ /^[0-9]*[[:space:]]*[A-Za-z0-9+\/=]+$/ # the number is that of the line
            in_pem = begins || line ~ /^[0-9[:space:]]*$/ || line ~ /(Proc-Type|DEK-Info): /
            out = ""
            rest = line
            while (match(rest, /[A-Za-z0-9+\/=]+/)) {
                run = substr(rest, RSTART, RLENGTH)
                if (RLENGTH >= 40) {
                    in_pem = 2
                    run = "[REDACTED_PRIVATE_KEY_BY_COLLECTOR]"
                }
                out = out substr(rest, 1, RSTART - 1) run
                rest = substr(rest, RSTART + RLENGTH)
            }
            line = tail ? "[REDACTED_PRIVATE_KEY_BY_COLLECTOR]" : out rest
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
            if (!match(low_rest, /--(password|passwd|secret|token|auth|key|keyfile|api-key|apikey|access-key|private-key)([[:space:]]+|=)[^[:space:]"'\'';]+/)) {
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
            if (!match(low_rest, /([a-z0-9_.-]+_pwd|[a-z0-9_.-]*(password|passwd|secret|api_key|api-key|apikey|access_token|auth_token|private_key|secret_key|client_secret|db_pass|token))[[:space:]]*[:=][[:space:]]*['\''"]?[^[:space:]"'\'';#]+['\''"]?/)) {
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

# Any account can choose the names of files and programs, and what it writes to a log. A line break in them would begin
# another line of this stream, such as one about a file of the system. shown puts a question mark, which stands for any
# letter in a shell, in place of
#   - each control character,
#   - each backslash, since awk -v and some echos turn "\n" into a line break,
#   - five dashes, since what stands between the two ends of a private key is left out later.
# one_line makes one line of each path that find prints with -print0, and quoted marks the lines of a log that look
# like a header of this stream.
shown() { tr '[:cntrl:]\\' '?' | sed 's/-----/?????/g'; }
clean() { printf '%s' "$1" | shown | cut -c 1-512; }
one_line() { tr '\n\000' '\001\n'; }
quoted() { sed 's/^[^[:alnum:]]*[=[]/?&/'; }

# real_path FILE prints the path without links in the directory. A fix changes no file behind one, and /home can be one.
real_path() {
    rp_dir=$(cd -P "${1%/*}" && pwd -P)
    [ -z "$ROOT_PREFIX" ] || rp_dir=${rp_dir#"$(cd -P "$ROOT_PREFIX" && pwd -P)"}
    printf '%s/%s' "${rp_dir%/}" "${1##*/}" | shown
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

# Updates also move the running file aside before they delete it (.name.old), and keep each version in a directory of its
# own. updated_beside says whether the file at a path below a root is gone for such a reason.
updated_beside() {
    ub_left="$2"
    ub_name="${2##*/}"
    case "$ub_name" in
        .?*.old)
            ub_name="${ub_name#.}"
            [ ! -f "$1${2%/*}/${ub_name%.old}" ] || return 0
            ;;
    esac
    ub_rest=""
    while [ -n "$ub_left" ]; do
        ub_part="${ub_left##*/}"
        ub_left="${ub_left%/*}"
        case "${ub_part##*-}" in
            [0-9]*.[0-9]* | v[0-9]*.[0-9]*) ub_like='*[0-9].[0-9]*' ;;
            *[!0-9a-f]*) ub_like="" ;;
            ????????????*) ub_like='*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*' ;;
            *) ub_like="" ;;
        esac
        if [ -n "$ub_like" ]; then
            # The pattern is one of the two above, and is to match file names.
            # shellcheck disable=SC2231
            for ub_other in "$1$ub_left"/$ub_like"$ub_rest"; do
                [ ! -f "$ub_other" ] || [ ! -x "$ub_other" ] || return 0
            done
        fi
        ub_rest="/$ub_part$ub_rest"
    done
    return 1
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
printf 'hostname=%s\nboot_id=%s\nuname=%s\nos_id=%s\nos_version=%s\n' \
    "${HOST_NAME:-unknown}" "${BOOT_ID:-unavailable}" "${UNAME_STR:-unknown}" "${OS_ID:-unknown}" "${OS_VERSION:-unknown}"
# The commands of a fix depend on these.
if [ -z "$ROOT_PREFIX" ]; then
    if [ -d /run/systemd/system ]; then echo "init=systemd"; elif [ -d /run/openrc ]; then echo "init=openrc"; fi
    meta_tools=""
    for meta_tool in sudo nft docker podman; do
        command -v "$meta_tool" >/dev/null 2>&1 && meta_tools="${meta_tools},${meta_tool}"
    done
    echo "tools=${meta_tools#,}"
fi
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
            clean "$u_found"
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
        # The name of the program stands in brackets before the numbers and can hold blanks and brackets of its own.
        state=$(awk '{ sub(/.*\) /, ""); s = $1 " " $20 } END { print s }' "${pdir}/stat" 2>/dev/null || true)
        ticks=${state#* }
        case "$state" in
            Z*|X*) continue ;; # has ended, and waits for its parent to notice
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
            comm=$(clean "$(head -n 1 "${pdir}/comm")")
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
        # An update puts another file at the path of the running one. A program in a container has its files below root.
        if [ "$flags" = deleted ]; then
            exe_root="${pdir}/root"
            [ -z "$ROOT_PREFIX" ] || exe_root="$ROOT_PREFIX"
            if [ -f "${exe_root}${exe_norm% (deleted)}" ] || updated_beside "$exe_root" "${exe_norm% (deleted)}"; then
                flags="replaced"
            fi
        fi
        exe_hash="none"
        if [ "$flags" != "none" ]; then
            exe_hash=$(hash_suspicious_exe "${pdir}/exe" "$exe_norm")
        fi
        # Whoever starts a program chooses its path. A tab in it would begin another field, such as the number of a
        # process that belongs to somebody else.
        printf 'PROC\tpid=%s\tppid=%s\tuid=%s\tuser=%s\tstart=%s\tticks=%s\tetime=%s\tcomm=%s\texe=%s\tflags=%s\tsha256=%s\targs=%s\n' \
            "$pid" "${ppid:-0}" "${uid:-0}" "${user:-0}" "${lstart:-unknown}" "$ticks" "${etime:-00:00}" \
            "${comm:-unknown}" "$(clean "${exe_norm:-unknown}")" "$flags" "$exe_hash" "$args"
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
fi | awk '
    # A line that is no connection belongs to the one before, whose program has a line break in its name. The 15
    # characters of a name are too few for the numbers and the two addresses.
    /^(tcp|udp)6? +([A-Z0-9-]+ +)?[0-9]+ +[0-9]+ +[^ "]+:[^ "]+ +[^ "]+:[^ "]+/ && NR > 1 { print line; line = $0; next }
    { line = line (NR > 1 ? " ?" : "") $0 }
    END { print line }'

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
# locked FILE: which of the attributes i (immutable) and a (append only) keep a file as it is.
locked() {
    lsattr -d "$1" 2>/dev/null | awk '{ gsub(/[^ia]/, "", $1); print $1 }'
}
# package_of FILE prints the package that brought a file.
package_of() {
    [ -z "$ROOT_PREFIX" ] || return 0
    # The loader puts the kind of processor in place of this, and Raspberry Pi OS relies on it.
    po_file=$(printf '%s' "$1" | sed "s/\${PLATFORM}/$(LD_SHOW_AUXV=1 /bin/true 2>/dev/null | awk '$1 == "AT_PLATFORM:" { print $2 }')/")
    case "$po_file" in
        *[!A-Za-z0-9/._+-]*) return 0 ;; # a pattern would match other files
    esac
    if command -v dpkg-query >/dev/null 2>&1; then
        # /lib is a link to /usr/lib, and packages name a file either way.
        po_out=$(for po_try in "$po_file" "${po_file#/usr}" "/usr$po_file"; do dpkg-query -S "$po_try" 2>/dev/null && break; done || true)
        po_out=${po_out%%:*}
    elif command -v rpm >/dev/null 2>&1; then
        po_out=$(rpm -qf --qf '%{NAME}\n' "$po_file" 2>/dev/null) || po_out=""
    else
        po_out=""
    fi
    printf '%s' "$po_out" | head -n 1
}
echo "[ld_so_preload]"
if [ -f "${ETC_DIR}/ld.so.preload" ] && [ -r "${ETC_DIR}/ld.so.preload" ]; then
    ld_hash=$(sha256_file "${ETC_DIR}/ld.so.preload")
    printf 'PRELOAD_FILE\tpath=/etc/ld.so.preload\tsha256=%s\tattributes=%s\n' "$ld_hash" "$(locked "${ETC_DIR}/ld.so.preload")"
    # A line can hold more than one library, with blanks or colons between them.
    awk '{ sub(/#.*/, ""); gsub(/:/, " "); for (i = 1; i <= NF; i++) print NR, NF, $i }' "${ETC_DIR}/ld.so.preload" | sanitize_forensic_stream | while read -r pl_line pl_count pl_entry; do
        printf 'PRELOAD_ENTRY\tpath=/etc/ld.so.preload\tline=%s\tcount=%s\tpackage=%s\tentry=%s\n' "$pl_line" "$pl_count" "$(package_of "$pl_entry")" "$pl_entry"
    done
fi

echo "[cron]"
emit_cron_file() {
    cf="$1"
    [ -f "$cf" ] && [ -r "$cf" ] || return 0
    disp=$(strip_prefix_path "$cf" | shown)
    chash=$(sha256_file "$cf")
    printf 'CRON_FILE\tpath=%s\tsha256=%s\tattributes=%s\n' "$disp" "$chash" "$(locked "$cf")"
    awk -v p="$disp" '!/^[[:space:]]*#/ && NF > 0 { printf "CRON_ENTRY\tpath=%s\tline=%d\tentry=%s\n", p, NR, $0 }' "$cf" | sanitize_forensic_stream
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
    for uf in "$sdir"/*.service "$sdir"/*.timer "$sdir"/*/*.service "$sdir"/*/*.timer "$sdir"/*.service.d/*.conf; do
        [ -f "$uf" ] && [ -r "$uf" ] || continue
        disp=$(strip_prefix_path "$uf" | shown)
        uhash=$(sha256_file "$uf")
        umtime="0"
        st_m=$(stat -c '%Y' "$uf" 2>/dev/null || stat -f '%m' "$uf" 2>/dev/null || echo "0")
        case "$st_m" in
            [0-9]*) umtime="$st_m" ;;
        esac
        printf 'SYSTEMD_UNIT\tpath=%s\tmtime=%s\tsha256=%s\tattributes=%s\n' "$disp" "$umtime" "$uhash" "$(locked "$uf")"
        awk -v p="$disp" '
            /^[[:space:]]*(ExecStart|ExecStartPre|ExecStartPost|ExecReload|ExecStop|OnCalendar|OnBootSec|OnUnitActiveSec|User|EnvironmentFile)[[:space:]]*=/ {
                printf "SYSTEMD_DIRECTIVE\tpath=%s\tline=%d\tentry=%s\n", p, NR, $0
            }
        ' "$uf" | sanitize_forensic_stream
    done
done

echo "[sshd_config]"
for scfg in "${ETC_DIR}/ssh/sshd_config" "${ETC_DIR}/ssh/sshd_config.d"/*.conf; do
    [ -f "$scfg" ] && [ -r "$scfg" ] || continue
    disp=$(strip_prefix_path "$scfg" | shown)
    awk -v p="$disp" '
        !/^[[:space:]]*#/ && tolower($1) ~ /^(authorizedkeyscommand|authorizedkeyscommanduser|authorizedkeysfile|permitrootlogin)$/ {
            printf "SSHD_DIRECTIVE\tpath=%s\tline=%d\tentry=%s\n", p, NR, $0
        }
    ' "$scfg" | sanitize_forensic_stream
done

echo "[shell_profiles]"
# inspect_profile_file FILE [ACCOUNT] looks at a file in the home directory of an account, or of the system.
inspect_profile_file() {
    pf="$1"
    [ -f "$pf" ] && [ -r "$pf" ] || return 0
    disp=$(real_path "$pf")
    phash=$(sha256_file "$pf")
    printf 'PROFILE_FILE\tpath=%s\tsha256=%s\tattributes=%s\n' "$disp" "$phash" "$(locked "$pf")"
    head -c 1000000 "$pf" | awk '{ print NR, $0 }' | sanitize_forensic_stream | awk -v p="$disp" -v account="$(clean "${2:-}")" '
        { n = $1; sub(/^[0-9]+ /, "") }
        !/^[[:space:]]*#/ && NF > 0 {
            low = tolower($0)
            if (low ~ /(curl|wget|nc |ncat|netcat|socat|\/dev\/tcp\/|base64|ld_preload|\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|bash -i|sh -i|python[0-9.]* -c|perl -e|prompt_command|alias sudo)/) {
                printf "PROFILE_ANOMALY\tpath=%s\taccount=%s\tline=%d\tentry=%s\n", p, account, n, $0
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
            inspect_profile_file "$upf" "$uname"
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
    find "$sbin_dir" -maxdepth 4 -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null | one_line | while IFS= read -r sf; do
        [ -n "$sf" ] || continue
        disp=$(strip_prefix_path "$sf" | shown)
        shash=$(sha256_file "$sf")
        smode=$(stat -c '%a' "$sf" 2>/dev/null || stat -f '%Lp' "$sf" 2>/dev/null || echo "suid")
        sowner=$(stat -c '%U:%G' "$sf" 2>/dev/null || stat -f '%Su:%Sg' "$sf" 2>/dev/null || echo "unknown")
        printf 'SUID_FILE\tpath=%s\tmode=%s\towner=%s\tsha256=%s\tattributes=%s\tpackage=%s\n' "$disp" "$smode" "$sowner" "$shash" "$(locked "$sf")" "$(package_of "$sf")"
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
# auth_lines: the last 500 logins and changes of accounts, and the last 500 of the other lines, in the
# order of the log. Whoever tries passwords fills it with failures, and chooses the names in them. KYUU
# itself logs in all the time.
auth_lines() {
    awk '
        !/(sshd|sudo|useradd|usermod|userdel|groupadd|passwd|chpasswd|su\[)/ { next }
        {
            kind = /Accepted |session opened|COMMAND=|new (user|group)|password changed|delete|add |change / && !/[Ff]ailed|[Ff]ailure|[Ii]nvalid user|preauth|not allowed|(for user |sudo(\[[0-9]+\])?: +)kyuu-(ro|enforce)[ (]/
            i = ++n[kind] % 500
            text[kind, i] = $0
            at[kind, i] = NR
        }
        END {
            for (kind = 0; kind < 2; kind++) next_one[kind] = n[kind] > 500 ? n[kind] - 499 : 1
            while (next_one[0] <= n[0] || next_one[1] <= n[1]) {
                kind = next_one[0] > n[0] || next_one[1] <= n[1] && at[1, next_one[1] % 500] < at[0, next_one[0] % 500]
                print text[kind, next_one[kind]++ % 500]
            }
        }'
}

emit_auth_log() {
    af="$1"
    [ -f "$af" ] && [ -r "$af" ] || return 0
    auth_lines < "$af" | sanitize_forensic_stream | quoted
}

auth_emitted=0
for cand_auth in "${VAR_DIR}/log/auth.log" "${VAR_DIR}/log/secure"; do
    if [ -f "$cand_auth" ] && [ -r "$cand_auth" ]; then
        emit_auth_log "$cand_auth"
        auth_emitted=1
    fi
done
if [ "$auth_emitted" -eq 0 ] && [ -z "$ROOT_PREFIX" ] && command -v journalctl >/dev/null 2>&1; then
    # Without a file, as on Debian 12, the journal has these lines between those of all other services.
    set --
    for au_name in sshd sshd-session sudo su useradd usermod userdel groupadd passwd chpasswd; do set -- "$@" "_COMM=$au_name"; done
    journalctl -q --no-pager -o short-iso --since -30d "$@" 2>/dev/null </dev/null | auth_lines | sanitize_forensic_stream | quoted || true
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
fi | quoted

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
            stat_macb_line "$ak_p" "$(clean "${homedir}/.ssh/authorized_keys")"
        fi
    done < "${ETC_DIR}/passwd"
fi

# ---------------------------------------------------------------------------
# 8. host_artifacts
#    Script files in web roots, probe files and accounts, MySQL log settings,
#    tunnel tool files, and resolver names. File content is never printed:
#    a file is reduced to its metadata, a hash, and marker names. Limits on
#    depth, count, bytes, and run time apply; a limit that was hit is reported.
# ---------------------------------------------------------------------------
echo "===KYUU_FORENSIC:host_artifacts==="
HA_TAB=$(printf '\t')
HA_NL='
'
HA_MAX_DEPTH=10
HA_MAX_FILES=20000
HA_MAX_READ=2000
HA_MAX_READ_BYTES=524288
HA_MAX_ROOTS=48
HA_MAX_SECONDS=60
HA_BATCH=200
HA_START=$(date +%s 2>/dev/null || echo 0)
HA_LIMITS=""
HA_TIMEOUT=""
if command -v timeout >/dev/null 2>&1 && timeout 5 true </dev/null >/dev/null 2>&1; then
    HA_TIMEOUT="timeout 20"
fi

ha_limit() {
    case ",$HA_LIMITS," in
        *",$1,"*) ;;
        *) HA_LIMITS="${HA_LIMITS:+${HA_LIMITS},}$1" ;;
    esac
}

ha_expired() {
    ha_now=$(date +%s 2>/dev/null || echo 0)
    [ $((ha_now - HA_START)) -ge "$HA_MAX_SECONDS" ]
}

# ha_batches CMD reads paths from stdin and calls CMD with up to HA_BATCH paths at a time.
ha_batches() {
    hab_cmd="$1"
    set --
    while IFS= read -r hab_f; do
        [ -n "$hab_f" ] || continue
        set -- "$@" "$hab_f"
        if [ "$#" -ge "$HA_BATCH" ]; then
            if ha_expired; then
                echo "T${HA_TAB}time"
                return 0
            fi
            "$hab_cmd" "$@" </dev/null || true
            set --
        fi
    done
    if [ "$#" -gt 0 ]; then
        "$hab_cmd" "$@" </dev/null || true
    fi
    return 0
}

HA_STAT="none"
if stat -c '%Y' / >/dev/null 2>&1; then
    HA_STAT="gnu"
elif stat -f '%m' / >/dev/null 2>&1; then
    HA_STAT="bsd"
fi

# mtime ctime mode owner uid size path
ha_stat_files() {
    case "$HA_STAT" in
        gnu) stat -c "S${HA_TAB}%Y${HA_TAB}%Z${HA_TAB}%a${HA_TAB}%U${HA_TAB}%u${HA_TAB}%s${HA_TAB}%n" -- "$@" 2>/dev/null || true ;;
        bsd) stat -f "S${HA_TAB}%m${HA_TAB}%c${HA_TAB}%Lp${HA_TAB}%Su${HA_TAB}%u${HA_TAB}%z${HA_TAB}%N" -- "$@" 2>/dev/null || true ;;
    esac
}

ha_hash_files() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$@" 2>/dev/null || true
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$@" 2>/dev/null || true
    fi
}

ha_mark_files() {
    grep -l -i -E -e "$HA_PATTERN" -- "$@" 2>/dev/null || true
}

HA_FN='(^|[^A-Za-z0-9_>:$])'
HA_IN='\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER[[:space:]]*\[[[:space:]]*.HTTP_)'
HA_EXEC='(system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec)[[:space:]]*\('
HA_DECODE='(gzinflate|gzuncompress|gzdecode|base64_decode|str_rot13|rawurldecode|strrev)[[:space:]]*\('
# One "name pattern" line per content marker. Patterns are extended regular expressions, case ignored.
ha_markers() {
    printf '%s\n' \
        "php_request_to_exec (${HA_FN}(eval|system|shell_exec|passthru|popen|proc_open|pcntl_exec)|(^|[^A-Za-z0-9_>:\$.])exec)[[:space:]]*\([^;]{0,200}${HA_IN}" \
        "php_request_to_assert ${HA_FN}assert[[:space:]]*\([[:space:]]*@?${HA_IN}" \
        "php_decode_to_eval ${HA_FN}(eval|assert)[[:space:]]*\([[:space:]]*@?${HA_DECODE}" \
        'php_request_callable \$_(GET|POST|REQUEST|COOKIE)[[:space:]]*\[[^]]{1,64}\][[:space:]]*\(' \
        "php_exec_call ${HA_FN}${HA_EXEC}" \
        "php_eval_call ${HA_FN}(eval|create_function)[[:space:]]*\(" \
        "php_request_input ${HA_IN}|php://input" \
        'jsp_process Runtime\.getRuntime|ProcessBuilder' \
        'jsp_request_input request\.(getParameter|getHeader|getInputStream|getReader|getQueryString)' \
        'jsp_class_load defineClass|URLClassLoader|extends[[:space:]]+ClassLoader' \
        'asp_process Process\.Start|ProcessStartInfo|WScript\.Shell|Shell\.Application' \
        'asp_request_input (^|[^A-Za-z0-9_])Request[[:space:]]*(\[|\(|\.(Form|QueryString|Item|Params|Headers|InputStream|BinaryRead|Files|Cookies))' \
        'asp_eval_request (eval|execute|executeglobal)[[:space:]]*\(?[[:space:]]*\(?Request[[:space:]]*[[(.]' \
        'asp_assembly_load Assembly\.Load' \
        'cfm_execute <cfexecute' \
        'cfm_request_input #(form|url|cgi)\.' \
        'database_log_header (mysqld|mariadbd)[^[:cntrl:]]{0,200}started with:'
}

# What a browser runs to send card numbers to an address that it writes in base64.
HA_CARD='cc[_-](number|cid|exp)|card[_-]?(number|cvc|cvv)|[^a-z]cvv2?[^a-z]'
HA_HIDDEN='((websocket|fetch|sendbeacon)[[:space:]]*\(|\.open[[:space:]]*\([^;,]{0,10},|\.(src|action)[[:space:]]*=)[^;,]{0,20}atob[[:space:]]*\('

# ha_find_pages ROOT. Shops write the directories left out by themselves, one file at a time.
ha_find_pages() {
    { $HA_TIMEOUT find -H "$1" -maxdepth 14 \
        \( -name .git -o -name .svn -o -name node_modules -o -name _cache -o -name cache -o -name view_preprocessed \) -prune -o \
        -type f \( -iname '*.js' -o -iname '*.phtml' -o -iname '*.tpl' -o -iname '*.twig' -o -iname '*.html' -o -iname '*.htm' \) \
        -print0 </dev/null 2>/dev/null || printf '\000!incomplete\000'; } | one_line
}

# ha_find_scripts ROOT [find arguments that prune roots listed before]
ha_find_scripts() {
    hfs_root="$1"
    shift
    { $HA_TIMEOUT find -H "$hfs_root" -maxdepth "$HA_MAX_DEPTH" "$@" \
        \( -name .git -o -name .svn -o -name node_modules \) -prune -o \
        -type f \( -iname '*.php' -o -iname '*.php[3-8]' -o -iname '*.phtml' -o -iname '*.phar' \
        -o -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' \
        -o -iname '*.war' -o -iname '*.cfm' \) -print0 </dev/null 2>/dev/null || printf '\000!incomplete\000'; } | one_line
}

HA_ROOTS=""
HA_ROOT_COUNT=0
HA_PREFIX=$(cd -P "${ROOT_PREFIX:-/}" 2>/dev/null && pwd -P || true)
HA_PREFIX=${HA_PREFIX%/}
# ha_add_root PATH SOURCE remembers one web root, without links in its path. System directories are not roots.
ha_add_root() {
    case "$1" in
        /*) ;;
        *) return 0 ;;
    esac
    har_p=$(cd -P "${ROOT_PREFIX}$1" 2>/dev/null && pwd -P || true)
    case "$har_p" in
        "${HA_PREFIX}"/*) har_p=${har_p#"$HA_PREFIX"} ;;
        *) return 0 ;;
    esac
    case "$har_p" in
        *[!A-Za-z0-9._/@+\ -]*|*/../*|*/..) return 0 ;;
        /etc|/etc/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/bin|/sbin|/lib|/lib64|/boot|/boot/*) return 0 ;;
        /usr|/usr/bin|/usr/sbin|/usr/lib|/usr/share|/usr/local|/var|/var/lib|/home|/root|/opt|/srv|/tmp|/mnt|/media) return 0 ;;
    esac
    case "${HA_NL}${HA_ROOTS}" in
        *"${HA_NL}${har_p}${HA_TAB}"*) return 0 ;;
    esac
    if [ "$HA_ROOT_COUNT" -ge "$HA_MAX_ROOTS" ]; then
        ha_limit roots
        return 0
    fi
    HA_ROOT_COUNT=$((HA_ROOT_COUNT + 1))
    HA_ROOTS="${HA_ROOTS}${har_p}${HA_TAB}$2${HA_NL}"
    return 0
}

# ha_add_roots SOURCE LIST takes one path per line.
ha_add_roots() {
    har_list=$(printf '%s\n' "$2" | head -n 256 || true)
    set -f
    har_ifs=$IFS
    IFS=$HA_NL
    for har_i in $har_list; do
        IFS=$har_ifs
        ha_add_root "$har_i" "$1"
        IFS=$HA_NL
    done
    IFS=$har_ifs
    set +f
    return 0
}

ha_config_paths() {
    hcp_kind="$1"
    hcp_file="$2"
    head -n 5000 "$hcp_file" 2>/dev/null | awk -v kind="$hcp_kind" '
    function unquote(s) {
        gsub(/^[ \t]+|[ \t;{]+$/, "", s)
        gsub(/^["\047]|["\047]$/, "", s)
        return s
    }
    kind != "tomcat" { sub(/^[ \t]*#.*/, "") }
    kind == "nginx" {
        rest = $0
        while (match(rest, /(^|[ \t;{])root[ \t]+[^;]+;/)) {
            seg = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            sub(/^[ \t;{]*root[ \t]+/, "", seg)
            print unquote(seg)
        }
    }
    kind == "apache" && tolower($1) == "documentroot" { sub(/^[ \t]*[^ \t]+[ \t]+/, ""); print unquote($0) }
    kind == "caddy" && $1 == "root" { print unquote(($2 ~ /^\//) ? $2 : $3) }
    kind == "tomcat" {
        rest = $0
        while (match(rest, /(appBase|docBase)="[^"]+"/)) {
            seg = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            sub(/^[^"]*"/, "", seg)
            sub(/"$/, "", seg)
            print seg
        }
    }' || true
}

HA_ROOT_CONFIGS_DENIED=0
ha_scan_config() {
    hsc_kind="$1"
    hsc_real="$2"
    [ -f "$hsc_real" ] || return 0
    hsc_disp=$(strip_prefix_path "$hsc_real")
    if [ ! -r "$hsc_real" ]; then
        HA_ROOT_CONFIGS_DENIED=$((HA_ROOT_CONFIGS_DENIED + 1))
        return 0
    fi
    hsc_paths=$(ha_config_paths "$hsc_kind" "$hsc_real" || true)
    if [ "$hsc_kind" = "tomcat" ]; then
        hsc_base=${hsc_disp%/*}
        case "$hsc_base" in
            /etc/tomcat*) hsc_base="/var/lib/${hsc_base#/etc/}" ;;
            *) hsc_base=${hsc_base%/*} ;;
        esac
        hsc_paths=$(printf '%s\n' "$hsc_paths" | awk -v b="$hsc_base" 'NF > 0 { print ($0 ~ /^\//) ? $0 : b "/" $0 }' || true)
    fi
    ha_add_roots "${hsc_kind}:$(clean "$hsc_disp")" "$hsc_paths"
    return 0
}

for ha_cfg in \
    "${ETC_DIR}/nginx/nginx.conf" "${ETC_DIR}/nginx/conf.d"/*.conf "${ETC_DIR}/nginx/sites-enabled"/* \
    "${ROOT_PREFIX}/usr/local/nginx/conf/nginx.conf" "${ROOT_PREFIX}/usr/local/nginx/conf/vhost"/*.conf \
    "${ROOT_PREFIX}/usr/local/openresty/nginx/conf/nginx.conf" \
    "${ROOT_PREFIX}/www/server/panel/vhost/nginx"/*.conf
do
    ha_scan_config nginx "$ha_cfg"
done
for ha_cfg in \
    "${ETC_DIR}/apache2/apache2.conf" "${ETC_DIR}/apache2/sites-enabled"/* \
    "${ETC_DIR}/httpd/conf/httpd.conf" "${ETC_DIR}/httpd/conf.d"/*.conf \
    "${ROOT_PREFIX}/usr/local/apache2/conf/httpd.conf" \
    "${ROOT_PREFIX}/www/server/panel/vhost/apache"/*.conf
do
    ha_scan_config apache "$ha_cfg"
done
for ha_cfg in "${ETC_DIR}/caddy/Caddyfile" "${ETC_DIR}/caddy/conf.d"/*; do
    ha_scan_config caddy "$ha_cfg"
done
for ha_cfg in \
    "${ETC_DIR}/tomcat"*/server.xml "${ROOT_PREFIX}/opt/tomcat"*/conf/server.xml \
    "${ROOT_PREFIX}/usr/local/tomcat"*/conf/server.xml "${ROOT_PREFIX}/opt/apache-tomcat"*/conf/server.xml
do
    ha_scan_config tomcat "$ha_cfg"
done

if [ -d "$PROC_DIR" ]; then
    ha_bases=$(grep -l -e '-Dcatalina\.base=/' "$PROC_DIR"/[0-9]*/cmdline </dev/null 2>/dev/null | head -n 16 | while IFS= read -r ha_pc; do
        tr '\000' '\n' < "$ha_pc" 2>/dev/null | awk '/^-Dcatalina\.base=\// { sub(/^-Dcatalina\.base=/, ""); print $0 "/webapps"; exit }' || true
    done || true)
    ha_add_roots "tomcat:process" "$ha_bases"
fi

HA_CTR_COUNT=0
HA_CTR_DENIED=0
if [ -d "${VAR_DIR}/lib/docker" ] && ! ls "${VAR_DIR}/lib/docker/containers" >/dev/null 2>&1; then
    HA_CTR_DENIED=1
fi
for ha_ctr in "${VAR_DIR}/lib/docker/containers"/*/config.v2.json; do
    [ -f "$ha_ctr" ] && [ -r "$ha_ctr" ] || continue
    [ "$HA_CTR_COUNT" -lt 256 ] || break
    HA_CTR_COUNT=$((HA_CTR_COUNT + 1))
    ha_cid=${ha_ctr%/config.v2.json}
    ha_cid=${ha_cid##*/}
    ha_mroots=$(tr ',' '\n' < "$ha_ctr" 2>/dev/null | awk '
    {
        if (match($0, /"Source":"[^"]*"/)) src = substr($0, RSTART + 10, RLENGTH - 11)
        if (match($0, /"Destination":"[^"]*"/)) {
            dst = substr($0, RSTART + 15, RLENGTH - 16)
            if (src != "" && dst ~ /^(\/var\/www|\/usr\/share\/nginx\/html|\/usr\/local\/apache2\/htdocs|\/usr\/local\/tomcat\/webapps|\/opt\/bitnami|\/srv)(\/|$)/) print src
            src = ""
        }
    }' | head -n 16 || true)
    ha_add_roots "container:$(clean "$ha_cid" | cut -c 1-12)" "$ha_mroots"
    # Containers with the name that an automated attack framework uses.
    tr ',' '\n' < "$ha_ctr" 2>/dev/null | awk '
        /"Running":true/ { running = "yes" }
        match($0, /"Name":"\/[^"]*"/) { name = substr($0, RSTART + 9, RLENGTH - 10) }
        image == "" && match($0, /"Image":"[^"]*"/) { image = substr($0, RSTART + 9, RLENGTH - 10); if (image ~ /^sha256:/) image = "" }
        END { if (tolower(name " " image) ~ /cairn-worker/) printf "HA_CONTAINER\tname=%s\timage=%s\trunning=%s\n", substr(name, 1, 128), substr(image, 1, 256), running }' || true
done

for ha_r in \
    "${VAR_DIR}/www" "${ROOT_PREFIX}/usr/share/nginx/html" "${ROOT_PREFIX}/usr/local/nginx/html" \
    "${ROOT_PREFIX}/srv/www" "${ROOT_PREFIX}/srv/http" "${ROOT_PREFIX}/usr/local/apache2/htdocs" \
    "${ROOT_PREFIX}/www/wwwroot" "${VAR_DIR}/lib/tomcat"*/webapps "${ROOT_PREFIX}/opt/tomcat"*/webapps \
    "${ROOT_PREFIX}/opt/apache-tomcat"*/webapps "${ROOT_PREFIX}/usr/local/tomcat"*/webapps \
    "${ROOT_PREFIX}/home"/*/public_html
do
    [ -d "$ha_r" ] || continue
    ha_add_root "$(strip_prefix_path "$ha_r")" "default"
done

printf 'HA_SCAN\tversion=1\tmax_depth=%s\tmax_files=%s\tmax_read=%s\tmax_read_bytes=%s\tmax_seconds=%s\tstat=%s\tconfigs_denied=%s\tcontainers_denied=%s\n' \
    "$HA_MAX_DEPTH" "$HA_MAX_FILES" "$HA_MAX_READ" "$HA_MAX_READ_BYTES" "$HA_MAX_SECONDS" "$HA_STAT" "$HA_ROOT_CONFIGS_DENIED" "$HA_CTR_DENIED"

if [ -n "$ROOT_PREFIX" ] && [ -r "${ROOT_PREFIX}/forensics/host_artifacts.tsv" ]; then
    sanitize_forensic_stream < "${ROOT_PREFIX}/forensics/host_artifacts.tsv"
fi

HA_FILES=""
HA_FILE_COUNT=0
HA_ROOT_ID=0
HA_DONE=""
set -f
ha_ifs=$IFS
IFS=$HA_NL
for ha_line in $HA_ROOTS; do
    ha_rp=${ha_line%%"$HA_TAB"*}
    ha_rs=${ha_line#*"$HA_TAB"}
    ha_real="${ROOT_PREFIX}${ha_rp}"
    HA_ROOT_ID=$((HA_ROOT_ID + 1))
    ha_state="ok"
    ha_n=0
    ha_odd=0
    ha_covered=0
    set --
    for ha_prev in $HA_DONE; do
        case "$ha_rp" in "$ha_prev"/*) ha_covered=1 ;; esac
        case "$ha_prev" in "$ha_rp"/*) set -- "$@" -path "${ROOT_PREFIX}${ha_prev}" -prune -o ;; esac
    done
    IFS=$ha_ifs
    HA_DONE="${HA_DONE}${ha_rp}${HA_NL}"
    if [ "$ha_covered" = "1" ]; then
        ha_state="covered"
    elif ha_expired; then
        ha_state="not_scanned"
        ha_limit time
    elif [ ! -r "$ha_real" ] || [ ! -x "$ha_real" ]; then
        ha_state="denied"
    else
        # Paths with control characters or backslashes, or over 512 bytes, are counted, not listed.
        ha_left=$((HA_MAX_FILES - HA_FILE_COUNT))
        ha_found=$(ha_find_scripts "$ha_real" "$@" | awk -v max="$ha_left" '
            $0 == "" { next }
            $0 == "!incomplete" { bad = 1; next }
            /[\001-\037\177\\]/ || !/^\// || length($0) > 512 { odd++; next }
            n >= max { over = 1; exit }
            { n++; print }
            END { printf "!%d %d %d %d\n", n, odd, over, bad }' || true)
        ha_tail=${ha_found##*!}
        ha_found=${ha_found%!*}
        # shellcheck disable=SC2086
        set -- $ha_tail
        ha_n=${1:-0}
        ha_odd=${2:-0}
        if [ "${3:-0}" = "1" ]; then
            ha_state="truncated"
            ha_limit files
        elif [ "${4:-0}" = "1" ]; then
            ha_state="partial"
        fi
        HA_FILES="${HA_FILES}${ha_found}"
        HA_FILE_COUNT=$((HA_FILE_COUNT + ha_n))
    fi
    ha_owner=$(ha_stat_files "$ha_real" | awk -F'\t' '{ print $5; exit }' || true)
    ha_dep=$(ha_stat_files "$ha_real/.git/FETCH_HEAD" "$ha_real/.git/ORIG_HEAD" "$ha_real/.git/HEAD" "$ha_real/.git/index" \
        "$ha_real/vendor/composer/installed.json" "$ha_real/composer.lock" "$ha_real/../composer.lock" "$ha_real/../.git/index" \
        | awk -F'\t' '{ s = s (s == "" ? "" : ",") $2 } END { print s }' || true)
    printf 'HA_ROOT\tid=%s\tpath=%s\tsource=%s\towner=%s\tstatus=%s\tfiles=%s\tskipped_names=%s\tdeploy_times=%s\n' \
        "$HA_ROOT_ID" "$(clean "$ha_rp")" "$ha_rs" "$(clean "${ha_owner:-unknown}")" "$ha_state" "$ha_n" "$ha_odd" "$ha_dep"
    IFS=$HA_NL
done
IFS=$ha_ifs
set +f

if [ -n "$HA_FILES" ]; then
    HA_META=$(printf '%s\n' "$HA_FILES" | awk 'NF > 0 && !seen[$0]++' | ha_batches ha_stat_files || true)
    # Read order: unusual directories and short numbered names first, then the newest files.
    HA_READ=$(printf '%s\n' "$HA_META" | awk -F'\t' -v cap="$HA_MAX_READ_BYTES" '
        $1 == "S" && $7 + 0 <= cap {
            p = tolower($8)
            t = ($2 > $3) ? $2 : $3
            pri = 2
            if (p ~ /\/(upload|uploads|uploadfile|uploadfiles|userfiles|attachment|attachments|avatar|avatars|files|image|images|img|imgs|media|cache|caches|tmp|temp)\//) pri = 1
            if (p ~ /\/(\.[^\/]*|[a-z]{1,2}[0-9]{3,4}[a-z]?\.[a-z]+|artx[^\/]*|pwn[^\/]*|artex-probe[^\/]*)$/) pri = 0
            printf "%d\t%s\t%s\n", pri, t, $8
        }' | sort -t "$HA_TAB" -k1,1n -k2,2nr 2>/dev/null | head -n "$HA_MAX_READ" | cut -f 3- || true)
    {
        printf '%s\n' "$HA_META"
        if [ -n "$HA_READ" ]; then
            printf '%s\n' "$HA_READ" | awk '{ print "R\t" $0 }'
            printf '%s\n' "$HA_READ" | ha_batches ha_hash_files | awk '/^T\t/ { print; next } /^[0-9a-f]+  \// { print "H\t" $1 "\t" substr($0, index($0, "  ") + 2) }'
            ha_markers | while IFS=' ' read -r ha_mname ha_mpat; do
                ha_expired && { echo "T${HA_TAB}time"; break; }
                HA_PATTERN=$ha_mpat
                printf '%s\n' "$HA_READ" | ha_batches ha_mark_files | awk -v m="$ha_mname" '/^T\t/ { print; next } { print "M\t" m "\t" $0 }'
            done
        fi
    } | awk -F'\t' -v pre="$ROOT_PREFIX" '
        $1 == "S" { n++; path[n] = $8; mt[n] = $2; ct[n] = $3; md[n] = $4; ow[n] = $5; ui[n] = $6; sz[n] = $7; next }
        $1 == "R" { if (!($2 in rd)) rd[$2] = "none"; next }
        $1 == "H" { sha[$3] = $2; next }
        $1 == "M" { rd[$3] = ((rd[$3] == "none" || rd[$3] == "") ? $2 : rd[$3] "," $2); next }
        $1 == "T" { late = 1 }
        END {
            for (i = 1; i <= n; i++) {
                p = path[i]
                m = (p in rd) ? rd[p] : "unread"
                if (m == "none" && !(p in sha)) m = "unread"
                h = (p in sha) ? sha[p] : "none"
                if (pre != "" && index(p, pre) == 1) p = substr(p, length(pre) + 1)
                gsub(/-----/, "?????", p)
                printf "HA_FILE\tmtime=%s\tctime=%s\tmode=%s\towner=%s\tuid=%s\tsize=%s\tsha256=%s\tmarkers=%s\tpath=%s\n", mt[i], ct[i], md[i], ow[i], ui[i], sz[i], h, m, p
            }
            if (late) print "HA_LIMIT\tname=time"
        }' || true
fi

# Probe files and tunnel tool files, by name, in a few directories.
HA_NAMED_STATE="ok"
for ha_d in /tmp /var/tmp /dev/shm /root /home /opt /srv /usr/local /var/www /usr/bin /usr/sbin; do
    ha_real="${ROOT_PREFIX}${ha_d}"
    [ -d "$ha_real" ] || continue
    if ha_expired; then
        HA_NAMED_STATE="partial"
        ha_limit time
        break
    fi
    if [ ! -r "$ha_real" ] || [ ! -x "$ha_real" ]; then
        HA_NAMED_STATE="partial"
        continue
    fi
    ha_dep_max=4
    case "$ha_d" in
        /usr/bin|/usr/sbin) ha_dep_max=1 ;;
    esac
    ha_hits=$($HA_TIMEOUT find -H "$ha_real" -maxdepth "$ha_dep_max" \( \
        -name 'artex-probe-*' -o -name 'zz[0-9][0-9][0-9]*' -o -name chisel -o -name 'chisel_[0-9]*' -o -name frpc -o -name frps \
        -o -name vpnserver -o -name vpnbridge -o -name vpnclient -o -name hamcore.se2 \
        -o -name adaptixserver -o -name AdaptixClient \) -print0 </dev/null 2>/dev/null \
        | one_line | awk -v passwd="${ETC_DIR}/passwd" -v pre="$ROOT_PREFIX" '
            BEGIN { while ((getline line < passwd) > 0) { split(line, s, ":"); home[pre s[6]] = 1 } } # part of an account
            /\/zz[0-9]+[^\/]*\.[^\/]*$/ && !/\/zz[0-9]+[_-]?(probe|cfg|perm)\.[a-z0-9]+$/ && !/\.(php[0-9]?|phtml|phar|jspx?|aspx?|sh|py|pl)$/ { next } # a picture or a list of a shop
            !($0 in home) && !/[\001-\037\177\\]/ && /^\// && length($0) <= 512 { print; n++; if (n >= 200) exit }' || true)
    [ -n "$ha_hits" ] || continue
    {
        printf '%s\n' "$ha_hits" | ha_batches ha_stat_files
        printf '%s\n' "$ha_hits" | while IFS= read -r ha_h; do
            [ -d "$ha_h" ] && printf 'D\t%s\n' "$ha_h"
            [ -f "$ha_h" ] && [ ! -L "$ha_h" ] && printf 'H\t%s\t%s\n' "$(sha256_file "$ha_h" </dev/null)" "$ha_h"
            true
        done
    } | awk -F'\t' -v pre="$ROOT_PREFIX" '
        $1 == "S" { n++; l[n] = $0; next }
        $1 == "D" { dir[$2] = 1; next }
        $1 == "H" { sha[$3] = $2 }
        END {
            for (i = 1; i <= n; i++) {
                split(l[i], a, "\t")
                p = a[8]
                k = (p in dir) ? "dir" : "file"
                h = (p in sha) ? sha[p] : "none"
                if (pre != "" && index(p, pre) == 1) p = substr(p, length(pre) + 1)
                gsub(/-----/, "?????", p)
                printf "HA_NAMED\tkind=%s\tmtime=%s\tctime=%s\tmode=%s\towner=%s\tsize=%s\tsha256=%s\tpath=%s\n", k, a[2], a[3], a[4], a[5], a[7], h, p
            }
        }' || true
done
printf 'HA_NAMED_STATE\tstatus=%s\n' "$HA_NAMED_STATE"
if [ -r "${ETC_DIR}/passwd" ]; then
    # An account that has expired lets nobody in.
    awk -F: -v shadow="${ETC_DIR}/shadow" -v today="$(($(date +%s) / 86400))" '
        BEGIN { while ((getline line < shadow) > 0) { split(line, s, ":"); if (s[8] != "" && s[8] + 0 <= today) expired[s[1]] = 1 } }
        tolower($1) ~ /^artex-?probe/ && !($1 in expired) { gsub(/[\001-\037\177]/, " "); printf "HA_ACCOUNT\tname=%s\tuid=%s\thome=%s\tshell=%s\n", substr($1, 1, 64), $3, $6, $7; n++; if (n >= 50) exit }' "${ETC_DIR}/passwd" || true
fi

# MySQL and MariaDB log settings. Only the log keys are printed.
for ha_db in \
    "${ETC_DIR}/my.cnf" "${ETC_DIR}/my.cnf.d"/*.cnf "${ETC_DIR}/mysql/my.cnf" "${ETC_DIR}/mysql/mariadb.cnf" \
    "${ETC_DIR}/mysql/conf.d"/*.cnf "${ETC_DIR}/mysql/mysql.conf.d"/*.cnf "${ETC_DIR}/mysql/mariadb.conf.d"/*.cnf \
    "${ROOT_PREFIX}/usr/local/mysql/my.cnf" "${ROOT_PREFIX}/usr/local/mysql/etc/my.cnf" \
    "${VAR_DIR}/lib/mysql/mysqld-auto.cnf"
do
    [ -f "$ha_db" ] || continue
    ha_disp=$(clean "$(strip_prefix_path "$ha_db")")
    if [ ! -r "$ha_db" ]; then
        printf 'HA_DBCONF\tpath=%s\tstatus=denied\n' "$ha_disp"
        continue
    fi
    printf 'HA_DBCONF\tpath=%s\tstatus=ok\n' "$ha_disp"
    case "$ha_db" in
        */mysqld-auto.cnf)
            head -c 262144 "$ha_db" 2>/dev/null | tr '\n' ' ' | awk -v p="$ha_disp" '
                {
                    rest = $0
                    while (match(rest, /"(general_log|general_log_file|slow_query_log|slow_query_log_file|log_output)"[ \t]*:[ \t]*[{][ \t]*"Value"[ \t]*:[ \t]*"[^"]*"/)) {
                        seg = substr(rest, RSTART + 1, RLENGTH - 2)
                        rest = substr(rest, RSTART + RLENGTH)
                        k = substr(seg, 1, index(seg, "\"") - 1)
                        sub(/^.*"/, "", seg)
                        gsub(/[\001-\037\177]/, " ", seg)
                        printf "HA_DBLOG\tpath=%s\tline=0\tkey=%s\tvalue=%s\n", p, k, substr(seg, 1, 512)
                    }
                }' || true
            ;;
        *)
            head -n 5000 "$ha_db" 2>/dev/null | awk -v p="$ha_disp" '
                /^[ \t]*[#;]/ { next }
                {
                    k = $0
                    v = ""
                    i = index($0, "=")
                    if (i > 0) { k = substr($0, 1, i - 1); v = substr($0, i + 1) }
                    gsub(/[ \t\r]/, "", k)
                    gsub(/-/, "_", k)
                    sub(/^loose_/, "", k)
                    k = tolower(k)
                    if (k == "log") k = "general_log_file"
                    if (k !~ /^(general_log|general_log_file|slow_query_log|slow_query_log_file|log_output)$/) next
                    gsub(/[\001-\037\177]/, " ", v)
                    sub(/[ ]+#.*$/, "", v)
                    gsub(/^[ ]+|[ ]+$/, "", v)
                    gsub(/^["\047]|["\047]$/, "", v)
                    printf "HA_DBLOG\tpath=%s\tline=%d\tkey=%s\tvalue=%s\n", p, NR, k, substr(v, 1, 512)
                }' || true
            ;;
    esac
done

# Names for remote addresses: static hosts entries and the systemd-resolved cache.
if [ -r "${ETC_DIR}/hosts" ]; then
    head -n 500 "${ETC_DIR}/hosts" 2>/dev/null | awk '
        { sub(/#.*/, ""); gsub(/[\001-\037\177]/, " ") }
        NF >= 2 && $1 !~ /^(127\.|::1$|fe00:|ff0|255\.)/ {
            for (i = 2; i <= NF && i <= 9; i++) printf "HA_NAME\tsource=hosts\taddr=%s\thost=%s\n", substr($1, 1, 64), substr($i, 1, 253)
        }' || true
fi
ha_cache=""
if [ -n "$ROOT_PREFIX" ]; then
    if [ -r "${ROOT_PREFIX}/network/resolver_cache.txt" ]; then
        ha_cache=$(head -n 5000 "${ROOT_PREFIX}/network/resolver_cache.txt")
    fi
elif [ -d /run/systemd/resolve ] && command -v resolvectl >/dev/null 2>&1; then
    ha_cache=$($HA_TIMEOUT resolvectl show-cache --no-pager </dev/null 2>/dev/null | head -n 5000 || true)
fi
if [ -n "$ha_cache" ]; then
    printf '%s\n' "$ha_cache" | awk '
        { gsub(/[\001-\037\177]/, " ") }
        $2 == "IN" && ($3 == "A" || $3 == "AAAA") && $4 != "" && n < 2000 {
            n++
            printf "HA_NAME\tsource=resolver_cache\taddr=%s\thost=%s\n", substr($4, 1, 64), substr($1, 1, 253)
        }' || true
    printf 'HA_NAME_STATE\tresolver_cache=read\n'
else
    printf 'HA_NAME_STATE\tresolver_cache=unavailable\n'
fi
# Templates and scripts for browsers that ask for card numbers, send data to a hidden address and were changed on their
# own. A release changes many at once, and those are left out.
HA_PAGES=$(printf '%s\n' "$HA_ROOTS" | awk -F'\t' '
    $1 != "" { print $1; if (sub(/\/pub$/, "", $1)) { print $1 "/app/design"; print $1 "/app/code" } }' | sort | awk '
    { for (r in kept) if (index($0 "/", r "/") == 1) next; kept[$0] = 1; print }' | while IFS= read -r ha_rp; do
        [ -d "${ROOT_PREFIX}${ha_rp}" ] || continue
        ha_expired && { echo "!incomplete"; break; }
        ha_find_pages "${ROOT_PREFIX}${ha_rp}"
    done | awk '
        $0 == "!incomplete" { late = 1; next }
        /[\001-\037\177\\]/ || !/^\// || length($0) > 512 { next }
        n >= 50000 { late = 1; exit }
        { n++; print }
        END { if (late) print "!incomplete" }' || true)
ha_stats=$(printf '%s\n' "$HA_PAGES" | awk '/^\//' | ha_batches ha_stat_files | sort -t "$HA_TAB" -k3,3n | awk -F'\t' -v cap="$HA_MAX_READ_BYTES" '
    $1 == "T" { print "!incomplete"; next }
    $1 == "S" { n++; at[n] = $3; size[n] = $7; line[n] = $0 }
    END {
        for (i = 1; i <= n; i++) {
            while (at[i] - at[lo + 1] > 3600) lo++
            while (hi < n && at[hi + 1] - at[i] <= 3600) hi++
            if (hi - lo <= 5 && size[i] + 0 <= cap) print line[i]
        }
    }' || true)
HA_PATTERN=$HA_CARD
ha_cards=$(printf '%s\n' "$ha_stats" | awk -F'\t' '$1 == "S" { print $8 }' | ha_batches ha_mark_files)
HA_PATTERN=$HA_HIDDEN
ha_found=$(printf '%s\n' "$ha_cards" | awk '/^\//' | ha_batches ha_mark_files)
case "$HA_STAT$HA_PAGES$ha_stats$ha_cards$ha_found$HA_NL" in
    none*|*"!incomplete"*|*"T${HA_TAB}time$HA_NL"*) echo "HA_PAGE_STATE${HA_TAB}status=partial" ;;
    *) echo "HA_PAGE_STATE${HA_TAB}status=ok" ;;
esac
{
    printf '%s\n' "$ha_found" | awk '/^\// && ++n <= 100' | while IFS= read -r ha_h; do
        printf 'H\t%s\t%s\n' "$(sha256_file "$ha_h" </dev/null)" "$ha_h"
    done
    printf '%s\n' "$ha_stats"
} | awk -F'\t' -v pre="$ROOT_PREFIX" '
    $1 == "H" { sha[$3] = $2; next }
    $1 == "S" && ($8 in sha) {
        p = $8
        if (pre != "" && index(p, pre) == 1) p = substr(p, length(pre) + 1)
        gsub(/-----/, "?????", p)
        printf "HA_PAGE\tmtime=%s\tctime=%s\tmode=%s\towner=%s\tuid=%s\tsize=%s\tsha256=%s\tpath=%s\n", $2, $3, $4, $5, $6, $7, sha[$8], p
    }' || true

printf 'HA_END\tlimits=%s\n' "${HA_LIMITS:-none}"

# ---------------------------------------------------------------------------
# 9. ai_services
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
    adb_disp=$(clean "$(strip_prefix_path "$adb_real")")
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
    acc_disp=$(clean "$(strip_prefix_path "$acc_real")")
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
    acf_disp=$(clean "$(strip_prefix_path "$acf_real")")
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
    ai_cid=$(clean "$ai_cid" | cut -c 1-12)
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
                printf 'AI_MOUNT\tcontainer=%s\tsource=%s\tdest=%s\n' "$ai_cid" "$(clean "$ai_msrc")" "$(clean "$ai_mdst")"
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
