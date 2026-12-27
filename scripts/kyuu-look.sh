#!/bin/sh
# KYUU — One read-only look at a host
# SPDX-License-Identifier: Apache-2.0
#
# The collector reads everything it knows about, at fixed times. This script answers one question in between:
# what is this process, who owns this file, what does this service log.
#
# Security contract:
#   - Runs one of the fixed looks below. It never runs a command, a pattern or an option that the caller names.
#   - Strictly read-only: no writes, no signals, no service changes, no outbound connections.
#   - Never prints the content of a file, the value of an argument or a variable, or a line of a log as it is.
#     Logs come out as patterns with a count.
#   - It may run as root through sudo, so it checks its arguments itself and trusts nobody who calls it.
#
# Output: "===KYUU_LOOK:<look>===", then "name|value" or "row|a|b|c" lines, then "===KYUU_LOOK_END===".

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL
TZ=UTC0
export TZ
unset IFS ENV BASH_ENV CDPATH 2>/dev/null || true

SELF="/usr/local/bin/kyuu-look.sh"
MAX_ROWS=120

usage() {
    cat <<'EOF'
Usage: kyuu-look.sh LOOK [ARGUMENT]

  processes              the busiest and the newest processes
  process PID            one process, its parents and its connections
  connections            open connections and the programs that hold them
  service NAME           state, account and program of a systemd unit
  log NAME               what a systemd unit logged in the last 24 hours, as patterns with a count
  file PATH              owner, mode, times and package of a file; a checksum when it is a program
  dir PATH               the entries of a directory, newest first
  changed PATH           files below a directory that changed in the last 3 days
  package NAME           version of a package, and which of its files were changed
  container NAME         image, account, rights, mounts and ports of a container
  logins                 the last logins
EOF
}

refuse() {
    echo "error: $1" >&2
    exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { usage >&2; exit 2; }
LOOK="$1"
ARG="${2:-}"

# Every argument is a plain word. Whatever a shell, an option parser or a pattern gives a meaning to is refused.
[ "${#ARG}" -le 240 ] || refuse "argument too long"
case "$ARG" in
    -*) refuse "argument must not begin with -" ;;
    *[!A-Za-z0-9_./@:+-]*) refuse "unsupported character in the argument" ;;
esac

case "$LOOK" in
    processes|connections|logins)
        [ -z "$ARG" ] || refuse "$LOOK takes no argument"
        ;;
    process)
        case "$ARG" in ''|0*|*[!0-9]*) refuse "process needs a process ID" ;; esac
        [ "${#ARG}" -le 9 ] || refuse "process needs a process ID"
        ;;
    file|dir|changed)
        case "$ARG" in
            /*) ;;
            *) refuse "$LOOK needs an absolute path" ;;
        esac
        case "$ARG/" in */../*|*/./*|*//*/) refuse "the path must not contain . or .." ;; esac
        case "$ARG/" in /proc/*|/sys/*|/dev/*) refuse "$LOOK does not read /proc, /sys and /dev" ;; esac
        ;;
    service|log|package|container)
        case "$ARG" in ''|*/*|.*) refuse "$LOOK needs a name" ;; esac
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

is_root() { [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; }

# The restricted account sees only its own processes and files. sudo allows it this script and nothing else.
if ! is_root && [ -x "$SELF" ] && [ -z "${KYUU_LOOK_PLAIN:-}" ] && command -v sudo >/dev/null 2>&1; then
    if sudo -n -l "$SELF" "$LOOK" ${ARG:+"$ARG"} >/dev/null 2>&1 </dev/null; then
        exec sudo -n "$SELF" "$LOOK" ${ARG:+"$ARG"} </dev/null
    fi
fi

# limited SECONDS COMMAND...: a look must not keep a busy host busy.
limited() {
    li_time="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$li_time" "$@" 2>/dev/null </dev/null || true
    else
        "$@" 2>/dev/null </dev/null || true
    fi
}

# clean: names come from every user of the host. One line stays one line, and a "|" separates fields only here.
clean() { printf '%s' "$1" | tr '|\001-\037\177' '_' | cut -c1-240; }

put() { printf '%s|%s\n' "$1" "$(clean "$2")"; }

unread() { printf 'unread|%s|%s\n' "$1" "$2"; }

account_of() {
    ao_name=$(awk -F: -v id="$1" '$3 == id { print $1; exit }' /etc/passwd 2>/dev/null || true)
    printf '%s' "${ao_name:-$1}"
}

# arguments_of PID: names of options only. A value can be a password.
arguments_of() {
    tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null | head -n 40 | awk '
        NR == 1 { next }
        match($0, /^--?[A-Za-z][A-Za-z0-9_-]*/) && RLENGTH <= 40 && ($0 ~ /^--/ || RLENGTH == 2) { out = out " " substr($0, 1, RLENGTH); next }
        { out = out " ..." }
        END { gsub(/( \.\.\.)+/, " ...", out); print substr(out, 2) }' || true
}

status_of() { awk -v want="$2:" '$1 == want { print $2; exit }' "/proc/$1/status" 2>/dev/null || true; }

one_process() {
    op_exe=$(readlink "/proc/$1/exe" 2>/dev/null || true)
    printf 'row|%s|%s|%s|%s|%s\n' "$1" "$(status_of "$1" PPid)" \
        "$(clean "$(account_of "$(status_of "$1" Uid)")")" "$(clean "$(status_of "$1" Name)")" "$(clean "${op_exe:-unknown}")"
}

connections() {
    if ! command -v ss >/dev/null 2>&1; then
        unread connections missing_tool
        return 0
    fi
    # state, local address, remote address, program and process ID
    limited 10 ss -H -tunap | awk -v pid="${1:-}" -v max="$MAX_ROWS" '
        {
            who = ""; id = ""
            if (match($0, /\(\("[^"]*",pid=[0-9]+/)) {
                who = substr($0, RSTART + 3, RLENGTH - 3); id = who
                sub(/",pid=.*/, "", who); sub(/.*,pid=/, "", id)
            }
            if (pid != "" && id != pid) next
            gsub(/[|]/, "_", who)
            if (++n <= max) print "row|" $1 "|" $2 "|" $5 "|" $6 "|" who "|" id
        }
        END { if (n > max) print "more|" n - max }'
}

echo "===KYUU_LOOK:${LOOK}==="
is_root || unread everything not_root

case "$LOOK" in
processes)
    echo "columns|pid|parent|account|cpu_percent|memory_percent|running_seconds|name"
    if ps -eo pid=,ppid=,user=,pcpu=,pmem=,etimes=,comm= >/dev/null 2>&1; then
        limited 10 ps -eo pid=,ppid=,user=,pcpu=,pmem=,etimes=,comm= --sort=-pcpu | awk -v max="$MAX_ROWS" '
            # The busiest, and those that began in the last hour.
            NR <= max / 2 || ($6 + 0 < 3600 && ++young <= max / 2) {
                name = $7; for (i = 8; i <= NF; i++) name = name " " $i
                gsub(/[|]/, "_", name)
                print "row|" $1 "|" $2 "|" $3 "|" $4 "|" $5 "|" $6 "|" name
            }'
    else
        unread processes missing_tool
    fi
    ;;

process)
    if [ ! -d "/proc/$ARG" ]; then
        put state gone
    else
        put state running
        put name "$(status_of "$ARG" Name)"
        put account "$(account_of "$(status_of "$ARG" Uid)")"
        put program "$(readlink "/proc/$ARG/exe" 2>/dev/null || echo unknown)"
        put directory "$(readlink "/proc/$ARG/cwd" 2>/dev/null || echo unknown)"
        put arguments "$(arguments_of "$ARG")"
        put unit "$(awk -F/ '{ print $NF; exit }' "/proc/$ARG/cgroup" 2>/dev/null || true)"
        put started "$(limited 5 ps -o lstart= -p "$ARG")"
        echo "columns|pid|parent|account|name|program"
        up="$ARG"
        steps=0
        while [ -n "$up" ] && [ "$up" -gt 0 ] 2>/dev/null && [ "$steps" -lt 12 ] && [ -d "/proc/$up" ]; do
            one_process "$up"
            up=$(status_of "$up" PPid)
            steps=$((steps + 1))
        done
        echo "columns|protocol|state|local|remote|name|pid"
        connections "$ARG"
    fi
    ;;

connections)
    echo "columns|protocol|state|local|remote|name|pid"
    connections
    ;;

service)
    if ! command -v systemctl >/dev/null 2>&1; then
        unread service missing_tool
    else
        # ExecStart is reduced to the program: its arguments can hold a password. Environment is not asked for.
        limited 10 systemctl show --no-pager \
            -p LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,User,MainPID,NRestarts,ActiveEnterTimestamp,ExecStart,ExecStartPre,ExecStartPost \
            -- "$ARG" | awk '
            { eq = index($0, "="); if (!eq) next; name = substr($0, 1, eq - 1); value = substr($0, eq + 1) }
            name ~ /^Exec/ { if (!match(value, /path=[^ ;]+/)) next; value = substr(value, RSTART + 5, RLENGTH - 5) }
            { gsub(/[|]/, "_", value); print name "|" substr(value, 1, 240) }'
    fi
    ;;

log)
    if ! command -v journalctl >/dev/null 2>&1; then
        unread log missing_tool
    else
        echo "columns|count|pattern"
        # A log can hold passwords, names and what an attacker sent. Only words that several lines share survive, and
        # everything with a digit, a quote or a separator in it is a "*".
        limited 20 journalctl --no-pager -q -o cat --since "-24h" -n 20000 -u "$ARG" | awk -v max=60 '
            {
                line = substr($0, 1, 400); gsub(/"[^"]*"|\047[^\047]*\047/, "*", line)
                n = split(line, w, /[ \t]+/); if (n > 24) n = 24
                out = ""
                for (i = 1; i <= n; i++) {
                    word = w[i]
                    if (word !~ /^[A-Za-z][a-z]*[:,.;]?$/ || length(word) > 20) word = "*"
                    out = out " " word
                }
                gsub(/( \*)+/, " *", out); seen[substr(out, 2)]++; total++
            }
            END {
                for (p in seen) if (seen[p] > 1) print seen[p] "|" p; else single++
                print "0lines|" total + 0; print "0single|" single + 0
            }' | sort -t'|' -k1,1rn | awk -F'|' -v max=60 '
            /^0/ { print substr($0, 2); next }
            ++n <= max { print "row|" $0 }'
    fi
    ;;

file)
    if [ ! -e "$ARG" ] && [ ! -L "$ARG" ]; then
        put state missing
    else
        stat -c 'type|%F
account|%U
group|%G
mode|%a
size|%s
changed|%y
status_changed|%z' -- "$ARG" 2>/dev/null || unread file missing_tool
        if [ -L "$ARG" ]; then put link_to "$(readlink "$ARG" 2>/dev/null || true)"; fi
        if [ -f "$ARG" ] && [ ! -L "$ARG" ]; then
            # The checksum of a program can be looked up. That of a file with a short secret would give it away.
            if [ -x "$ARG" ] && [ "$(stat -c %s -- "$ARG" 2>/dev/null || echo 999999999)" -le 209715200 ]; then
                put sha256 "$(limited 20 sha256sum -- "$ARG" | awk '{ print $1 }')"
            fi
            owner=""
            if command -v dpkg-query >/dev/null 2>&1; then
                owner=$(limited 10 dpkg-query -S "$ARG" | awk -F': ' 'NR == 1 { print $1 }')
            elif command -v rpm >/dev/null 2>&1; then
                owner=$(limited 10 rpm -qf --qf '%{NAME}\n' "$ARG" | awk 'NR == 1 && NF == 1')
            elif command -v apk >/dev/null 2>&1; then
                owner=$(limited 10 apk info -W "$ARG" | awk 'NR == 1 { print $NF }')
            fi
            put package "${owner:-none}"
        fi
    fi
    ;;

dir)
    if [ ! -d "$ARG" ]; then
        put state missing
    elif ! find / -maxdepth 0 -printf '' 2>/dev/null; then # busybox
        unread dir missing_tool
    else
        echo "columns|type|account|mode|size|changed|name"
        limited 15 find "$ARG" -xdev -mindepth 1 -maxdepth 1 -printf '%T@|%y|%u|%m|%s|%TY-%Tm-%TdT%TH:%TM|%f\n' |
            tr '\001-\011\013-\037\177' '_' | sort -t'|' -k1,1rn | awk -F'|' -v max="$MAX_ROWS" '
            NF == 7 && ++n <= max { print "row|" $2 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7 }
            END { if (n > max) print "more|" n - max }'
    fi
    ;;

changed)
    if [ ! -d "$ARG" ]; then
        put state missing
    elif ! find / -maxdepth 0 -printf '' 2>/dev/null; then # busybox
        unread changed missing_tool
    else
        echo "columns|type|account|mode|size|changed|name"
        # -ctime: the owner of a file can set back its other time.
        limited 30 find "$ARG" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune -o \
            -type f -ctime -3 -printf '%C@|%y|%u|%m|%s|%CY-%Cm-%CdT%CH:%CM|%p\n' |
            tr '\001-\011\013-\037\177' '_' | sort -t'|' -k1,1rn | awk -F'|' -v max="$MAX_ROWS" '
            NF == 7 && ++n <= max { print "row|" $2 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7 }
            END { if (n > max) print "more|" n - max }'
    fi
    ;;

package)
    if command -v dpkg-query >/dev/null 2>&1; then
        # shellcheck disable=SC2016 # dpkg-query fills these in
        put version "$(limited 10 dpkg-query -W -f '${Version}' "$ARG")"
        echo "columns|difference|file"
        limited 30 dpkg --verify "$ARG" | awk -v max="$MAX_ROWS" '++n <= max { print "row|" $1 "|" $NF }'
    elif command -v rpm >/dev/null 2>&1; then
        put version "$(limited 10 rpm -q --qf '%{VERSION}-%{RELEASE}' "$ARG")"
        echo "columns|difference|file"
        limited 30 rpm -V --noscripts "$ARG" | awk -v max="$MAX_ROWS" '++n <= max { print "row|" $1 "|" $NF }'
    elif command -v apk >/dev/null 2>&1; then
        put version "$(limited 10 apk info -v "$ARG" | awk 'NR == 1 { print $1 }')"
    else
        unread package missing_tool
    fi
    ;;

container)
    engine=""
    for tool in docker podman; do
        if command -v "$tool" >/dev/null 2>&1; then engine="$tool"; break; fi
    done
    if [ -z "$engine" ]; then
        unread container missing_tool
    else
        # Fixed fields: variables, labels and arguments of a container can hold passwords.
        limited 15 "$engine" inspect --type container --format 'name|{{.Name}}
image|{{.Config.Image}}
state|{{.State.Status}}
created|{{.Created}}
account|{{.Config.User}}
privileged|{{.HostConfig.Privileged}}
network|{{.HostConfig.NetworkMode}}
host_pids|{{.HostConfig.PidMode}}
added_rights|{{.HostConfig.CapAdd}}
{{range .Mounts}}mount|{{.Source}} -> {{.Destination}} writable={{.RW}}
{{end}}{{range $port, $to := .HostConfig.PortBindings}}{{range $to}}port|{{.HostIp}}:{{.HostPort}} -> {{$port}}
{{end}}{{end}}' "$ARG" | awk 'NF' | head -n "$MAX_ROWS"
        echo "columns|change|file"
        limited 20 "$engine" diff "$ARG" | awk -v max="$MAX_ROWS" '
            { kind = $1; sub(/^[^ ]+ /, ""); gsub(/[|]/, "_") }
            ++n <= max { print "row|" kind "|" $0 }
            END { if (n > max) print "more|" n - max }'
    fi
    ;;

logins)
    if command -v last >/dev/null 2>&1; then
        echo "columns|account|terminal|from|when"
        limited 10 last -w -i -n "$MAX_ROWS" | awk '
            NF < 5 || /^(wtmp|reboot|shutdown|runlevel)/ { next }
            { when = $4; for (i = 5; i <= NF; i++) when = when " " $i; gsub(/[|]/, "_", when); print "row|" $1 "|" $2 "|" $3 "|" when }'
    else
        unread logins missing_tool
    fi
    ;;
esac

echo "===KYUU_LOOK_END==="
