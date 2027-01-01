#!/bin/sh
# KYUU — One read-only look at a host
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#
# The collector reads everything it knows about, at fixed times. This script answers one question in between:
# what is this process, who owns this file, what does this service log.
#
# Security contract:
#   - Runs one of the fixed looks below. It never runs a command, a pattern or an option that the caller names.
#   - Strictly read-only: no writes, no signals, no service changes, no outbound connections.
#   - Never prints the content of a file, the value of an argument or a variable, or a line of a log as it is.
#     Logs come out as patterns with a count. "decoys" shows what attackers asked a honeypot for: names of events
#     and the beginning of paths, never a body. It also counts fake keys given away and sums up their uses by
#     address, count, times, ports and service names, never the value of a key, a tag or a token.
#     "tried" shows which accounts that do not exist somebody named to log in, and from where. It prints only names
#     of one shape: whatever else a stranger typed there, like a password, stays on the host.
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
# The owner of the host names the logs of the honeypots in this file.
DECOY_LIST="/etc/kyuu/decoy-logs"
DECOY_OWNER=0
DECOY_FILE_BYTES=31457280 # read from the end of one log
DECOY_ALL_BYTES=62914560  # and of all together
DECOY_FILES=20
DECOY_SECONDS=20
DECOY_KEY_BYTES=8388608   # of the lists of fake keys
DECOY_USE_BYTES=104857600 # of the logs of their uses
DECOY_KEY_SECONDS=3
DECOY_USE_SECONDS=7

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
  decoys                 who attacked the honeypots of this host in the last 24 hours. Logs with one JSON object
                         on each line are named in /etc/kyuu/decoy-logs: an absolute path or a glob on each
                         line (# for comments), or "keys PATH" for fake keys given away and "uses PATH" for
                         their uses elsewhere. Never prints a body or the value of a key, a tag or a token
  tried SECONDS          who tried to log in with SSH since then as an account that does not exist and whose name
                         ends in seven digits. SECONDS count from 1970, at most 14 days back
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
    processes|connections|logins|decoys)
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
    tried)
        # The second number is the port of this very login. sudo drops SSH_CONNECTION, so it goes along.
        case "$ARG" in ''|:*|*[!0-9:]*|*:*:*) refuse "tried needs a time in seconds" ;; esac
        [ "${#ARG}" -le 17 ] || refuse "tried needs a time in seconds"
        set -- ${SSH_CONNECTION:-}
        [ -z "${2:-}" ] || ARG="${ARG%%:*}:$2"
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

# owner_only PATH: whether nobody but the owner of the host can change this file or directory.
owner_only() {
    [ ! -L "$1" ] || return 1
    # shellcheck disable=SC2012 # the options of stat differ between systems
    ls -ldn -- "$1" 2>/dev/null | awk -v owner="$DECOY_OWNER" '
        NR == 1 { ok = $3 == owner && substr($1, 6, 1) != "w" && substr($1, 9, 1) != "w" }
        END { exit !ok }'
}

# decoy_named KIND: the paths or globs of this kind ("log", "keys" or "uses") in the list, one on each line. "keys" and
# "uses" lines do not begin with "/", so a look script of an older version skips them.
decoy_named() {
    tr -d '\r' < "$DECOY_LIST" | awk -v kind="$1" '
        {
            sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "")
            if (kind != "log" && !sub("^" kind "[ \t]+", "")) next
            if (substr($0, 1, 1) == "/") print
        }'
}

# decoy_logs KIND: the logs of this kind that the list names, the one that changed last first. A honeypot that was taken
# over can put a link in the place of its log, so links are named and not followed.
decoy_logs() {
    dl_kind="$1"
    dl_list=$(decoy_named "$dl_kind")
    (
        # Names can have spaces, so only the end of a line separates them.
        IFS='
'
        set +f
        # shellcheck disable=SC2086 # the globs of the list
        set -- $dl_list
        set -f
        dl_links=0
        for dl_file in "$@"; do
            shift
            case "$dl_file" in *"$IFS"*) continue ;; esac
            if [ -L "$dl_file" ]; then
                dl_links=$((dl_links + 1))
                if [ "$dl_links" -le 5 ]; then unread "$(clean "$dl_file")" link >&3; fi
            elif [ -f "$dl_file" ] && [ -r "$dl_file" ]; then
                set -- "$@" "$dl_file"
            fi
        done
        # shellcheck disable=SC2012 # find does not sort
        if [ "$#" -gt 0 ]; then ls -1dt -- "$@" 2>/dev/null | awk '!seen[$0]++'; fi
    ) | while IFS= read -r dl_file && [ "${dl_links:=0}" -lt 5 ]; do
        # Keys count from any day, so a list of keys that did not change is read, too.
        if [ "$dl_kind" != "keys" ] && [ -z "$(find "$dl_file" -prune -type f -mtime -1 2>/dev/null)" ]; then break; fi
        dl_dir="${dl_file%/*}"
        if [ "$(CDPATH='' cd -P -- "$dl_dir/" 2>/dev/null && pwd -P)" = "${dl_dir:-/}" ]; then
            printf '%s\n' "$dl_file"
        else
            dl_links=$((dl_links + 1))
            unread "$(clean "$dl_file")" link >&3
        fi
    done | head -n $((DECOY_FILES + 1))
}

# decoy_lines FILES FILE_BYTES ALL_BYTES SECONDS: the end of each of these logs, within these byte and time limits.
# "#file" begins a log, "#cut" says that this one begins earlier, and "#left" that something was left out.
decoy_lines() {
    [ -n "$1" ] || return 0
    dl_number=$(printf '%s\n' "$1" | awk 'END { print NR }')
    if [ "$dl_number" -gt "$DECOY_FILES" ]; then
        echo "#left"
        dl_number="$DECOY_FILES"
    fi
    dl_bytes="$3"
    dl_end=$(($(date +%s) + $4))
    printf '%s\n' "$1" | while IFS= read -r dl_file && [ "$dl_number" -gt 0 ]; do
        # What a short log does not need is for those after it.
        dl_most=$((dl_bytes / dl_number))
        dl_number=$((dl_number - 1))
        if [ "$dl_most" -gt "$2" ]; then dl_most="$2"; fi
        dl_time=$((dl_end - $(date +%s)))
        if [ "$dl_time" -le 0 ]; then echo "#left"; break; fi
        if [ -L "$dl_file" ] || [ ! -f "$dl_file" ]; then continue; fi
        # shellcheck disable=SC2012 # the options of stat differ between systems
        dl_size=$(ls -ldn -- "$dl_file" 2>/dev/null | awk 'NR == 1 { print $5 + 0 }')
        echo "#file"
        if [ "${dl_size:-0}" -gt "$dl_most" ]; then
            echo "#cut"
            limited "$dl_time" nice -n 19 tail -c "$dl_most" "$dl_file" | sed 1d # the first line lacks its beginning
            dl_bytes=$((dl_bytes - dl_most))
        else
            limited "$dl_time" nice -n 19 head -c "$dl_most" "$dl_file"
            dl_bytes=$((dl_bytes - ${dl_size:-0}))
        fi
        echo
    done
    # A log that took all the time was not read to its end.
    if [ "$(date +%s)" -ge "$dl_end" ]; then echo "#left"; fi
}

# decoy_records MODE NOW: the records of decoy_lines in mode "logs", "keys" or "uses", with one set of awk functions.
# Attackers wrote what is in them. A quote inside a JSON string is escaped, so between the quotes that are left stand
# names and values, and only names at the top level count. The value of a key, a tag or a token is never printed.
decoy_records() {
    nice -n 19 awk -v mode="$1" -v now="$2" -v max_known=5000 -v max_sources=50000 '
    function cleaned(text, most) {
        if (index(text, "\\u00")) { gsub(/\\u0026/, "\\&", text); gsub(/\\u003[cC]/, "<", text); gsub(/\\u003[eE]/, ">", text) }
        gsub(/[|\001-\037\177]/, "_", text)
        return substr(text, 1, most)
    }

    # address(text): the address in it, or "". Some programs write the port behind it.
    function address(text,   n, i, p, a) {
        if (text in good) return good[text]
        if (length(text) > 60) return ""
        a = tolower(text)
        if (a ~ /^\[[0-9a-f:.]+\]:[0-9]+$/) { sub(/^\[/, "", a); sub(/\]:[0-9]+$/, "", a) }
        else if (a ~ /^[0-9.]+:[0-9]+$/) sub(/:[0-9]+$/, "", a)
        if (a ~ /^::ffff:[0-9]+\./) a = substr(a, 8)
        if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
            split(a, p, ".")
            for (i = 1; i <= 4; i++) if (length(p[i]) > 3 || p[i] + 0 > 255 || p[i] ~ /^0./) return ""
        } else {
            if (a !~ /^[0-9a-f:]+$/ || a ~ /:::/ || a ~ /::.*::/ || a ~ /^:[^:]/ || a ~ /[^:]:$/) return ""
            n = split(a, p, ":")
            if (n < 3 || n > 9 || (n != 8 && a !~ /::/)) return ""
            for (i = 1; i <= n; i++) if (length(p[i]) > 4) return ""
        }
        if (known < max_known) good[text] = a
        return a
    }

    # seconds(text): the time since 1970, or 0. Not every awk has mktime.
    function seconds(text,   y, m, at, zone, east) {
        if (text ~ /^[0-9]+$/ || text ~ /^[0-9]+\.[0-9]+$/) {
            at = text + 0
            while (at > 100000000000) at /= 1000 # milliseconds and finer
            return int(at)
        }
        if (text !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) return 0
        if (substr(text, 1, 10) != last_day) {
            last_day = substr(text, 1, 10); y = substr(text, 1, 4) + 0; m = substr(text, 6, 2) + 0
            if (m <= 2) { y--; m += 12 }
            last_midnight = 86400 * (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + substr(text, 9, 2) - 719469)
        }
        at = last_midnight + substr(text, 12, 2) * 3600 + substr(text, 15, 2) * 60 + substr(text, 18, 2)
        zone = substr(text, 20); sub(/^\.[0-9]*/, "", zone)
        if (zone ~ /^[+-][0-9][0-9]:?[0-9][0-9]$/) {
            east = substr(zone, 2, 2) * 3600 + substr(zone, length(zone) - 1) * 60
            at += substr(zone, 1, 1) == "-" ? east : -east
        }
        return at
    }
    function iso(at,   s, z, era, d, y, m) {
        z = int(at / 86400); s = at - z * 86400; z += 719468
        era = int(z / 146097); d = z - era * 146097
        y = int((d - int(d / 1460) + int(d / 36524) - int(d / 146096)) / 365)
        d -= 365 * y + int(y / 4) - int(y / 100)
        m = int((5 * d + 2) / 153); d -= int((153 * m + 2) / 5) - 1
        m += m < 10 ? 3 : -9; y += era * 400 + (m <= 2)
        return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, int(s / 3600), int(s % 3600 / 60), s % 60)
    }

    # read_record(line): puts the values of the wanted names into V and the tags into TAG. Returns 0 when it is no record.
    function read_record(line,   n, i, s, t, last, depth, name, in_tags, part) {
        split("", V); tags = 0
        if (index(line, "\\")) { gsub(/\\\\/, "/", line); gsub(/\\"/, "\047", line) }
        n = split(line, part, "\"")
        if (n % 2 == 0) return 0 # a string has no end
        # The odd parts stand between the strings, which are the even ones.
        for (i = 1; i <= n; i += 2) {
            s = part[i]
            if (s == ":" || s == ": ") last = ":"
            else if (s == "," || s == ", ") last = ","
            else {
                gsub(/[ \t\r]+/, "", s)
                if (index(s, "}{")) return 0 # two records
                if (depth == 1 && (name in want) && !(name in V) && match(s, /^:[0-9][0-9.]*[,}]/)) V[name] = substr(s, 2, RLENGTH - 2)
                last = substr(s, length(s))
                t = s; depth += gsub(/[[{]/, "", t) - gsub(/[]}]/, "", t)
                if (depth < 1 && i < n) return 0
                if (depth < 2) in_tags = 0
                else if (s == ":[" && depth == 2 && name == "tags") in_tags = 1
            }
            if (i == n) break
            if (depth == 2 && in_tags) { if (tags < 8) TAG[++tags] = part[i + 1] }
            else if (depth != 1) continue
            else if (last != ":") name = part[i + 1]
            else if ((name in want) && !(name in V)) V[name] = part[i + 1]
        }
        return depth == 0
    }
    function first_of(a, b, c, d, e) { return (a in V) ? V[a] : (b in V) ? V[b] : (c in V) ? V[c] : (d in V) ? V[d] : (e in V) ? V[e] : "" }

    # with(list, word): the list with one more word, unless it is there or there is no room. gawk 5.3 breaks off when it
    # gets an element that has no value yet, so the callers put "" behind it.
    function with(list, word) {
        if (word == "" || index(" " list " ", " " word " ") || length(list) + length(word) > 230) return list
        return list == "" ? word : list " " word
    }
    function note_name(who, name, room,   more) {
        if (!room) room = 8
        if (kinds[who] >= room) return
        name = cleaned(name, 40); gsub(/ /, "_", name)
        more = with(names[who] "", name)
        if (more != names[who] "") { names[who] = more; kinds[who]++ }
    }
    function hours_of(who,   h, out) {
        for (h = 0; h < 24; h++) out = out (h ? "," : "") hours[who, h] + 0
        return out
    }

    BEGIN {
        if (mode == "keys") {
            n = split("ts timestamp time @timestamp key canary token id", w, " ")
        } else if (mode == "uses") {
            n = split("ts timestamp time @timestamp ip src_ip src_host remote_addr port dst_port dest_port local_port tag canary token key initiator_pub chan service protocol event kind", w, " ")
        } else {
            n = split("ts timestamp time @timestamp ip src_ip src_host remote_addr port dst_port dest_port local_port method path eventid event kind", w, " ")
        }
        for (i = 1; i <= n; i++) want[w[i]] = 1
        from = now - now % 3600 - 23 * 3600
        day_from = now - 86400
    }
    /^#file/ { files++; earlier = 0; next }
    /^#cut/ { if (mode == "logs") earlier = 1; else cut = 1; next }
    /^#left/ { cut = 1; next }
    /^[ \t\r]*$/ { next }
    mode == "logs" {
        if ($0 !~ /^[ \t]*[{]/ || !read_record($0)) { odd++; next }
        at = seconds(first_of("ts", "timestamp", "time", "@timestamp"))
        who = address(first_of("ip", "src_ip", "src_host", "remote_addr"))
        if (at <= 0 || at > now + 300 || who == "") { odd++; next }
        # What a long log has further up is missing only when it is of the last 24 hours, too.
        if (earlier) { earlier = 0; if (at >= from) cut = 1 }
        if (at < from) next

        h = int((at - from) / 3600); if (h > 23) h = 23
        records++; hours["", h]++
        # The host can be small, so what is kept about the sources has a limit.
        if (!(who in count)) {
            if (sources >= max_sources) { cut = 1; next }
            sources++; count[who] = 0
            if (known < max_known) { known++; first[who] = last_at[who] = at }
        }
        if (!(who in first)) next
        count[who]++
        hours[who, h]++
        if (at < first[who]) first[who] = at
        if (at > last_at[who]) last_at[who] = at

        port = first_of("port", "dst_port", "dest_port", "local_port")
        if (port ~ /^[0-9]+$/ && port + 0 > 0 && port + 0 < 65536 && length(ports[who]) < 40) ports[who] = with(ports[who] "", port + 0)
        event = first_of("eventid", "event", "kind", "")
        for (i = 1; i <= tags; i++) note_name(who, TAG[i])
        if (!tags) note_name(who, event)
        if (samples[who] < 5) {
            asked = ("path" in V) && V["path"] != "" ? (("method" in V) ? substr(V["method"], 1, 16) " " : "") V["path"] : event
            asked = cleaned(asked, 120)
            alike = asked; sub(/[?].*/, "", alike)
            if (alike != "" && !((who, alike) in had)) { had[who, alike] = 1; sample[who, ++samples[who]] = asked }
        }
    }
    mode == "keys" {
        if ($0 !~ /^[ \t]*[{]/ || !read_record($0)) next
        at = seconds(first_of("ts", "timestamp", "time", "@timestamp"))
        if (at <= 0 || at > now + 300) next
        if (V["key"] == "" && V["canary"] == "" && V["token"] == "" && V["id"] == "") next
        given++
        if (at >= day_from) day++
        if (at > last_key) last_key = at
    }
    mode == "uses" {
        # Most of what comes to a listener has no fake key in it. This is cheaper than read_record.
        if ($0 !~ /"(tag|canary|token|key|initiator_pub)"[ \t]*:[ \t]*("[^"]|[0-9])/) next
        if ($0 !~ /^[ \t]*[{]/ || !read_record($0)) next
        at = seconds(first_of("ts", "timestamp", "time", "@timestamp"))
        who = address(first_of("ip", "src_ip", "src_host", "remote_addr"))
        if (at <= 0 || at > now + 300 || who == "" || at < day_from) next
        if (V["tag"] == "" && V["canary"] == "" && V["token"] == "" && V["key"] == "" && V["initiator_pub"] == "") next
        records++
        # The host can be small, so at most max_known addresses are kept, here as in the cache of address().
        if (!(who in count)) {
            if (sources >= max_known) { cut = 1; next }
            sources++; known++; count[who] = 0
            first[who] = last_at[who] = at
        }
        count[who]++
        if (at < first[who]) first[who] = at
        if (at > last_at[who]) last_at[who] = at

        port = first_of("port", "dst_port", "dest_port", "local_port")
        if (port ~ /^[0-9]+$/ && port + 0 > 0 && port + 0 < 65536 && length(ports[who]) < 40) ports[who] = with(ports[who] "", port + 0)
        note_name(who, first_of("chan", "service", "protocol", "event", "kind"), 4)
    }
    # The numbers in front of the uses lines are for sort; decoy_table and decoy_use_table take them away.
    END {
        if (mode == "logs") {
            print "0|7|0|from|" iso(from); print "0|6|0|files|" files + 0; print "0|5|0|records|" records + 0; print "0|4|0|sources|" sources + 0
            print "0|3|0|odd|" odd + 0; print "0|2|0|cut|" cut + 0; print "0|1|0|hours|" hours_of("")
            for (who in first) {
                line = who "|" count[who] "|" iso(first[who]) "|" iso(last_at[who]) "|" ports[who] "|" names[who] "|" hours_of(who)
                for (i = 1; i <= 5; i++) line = line "|" sample[who, i]
                print "1|" kinds[who] + 0 "|" count[who] "|" line
            }
        } else if (mode == "keys") {
            print "keys_given|" given + 0
            print "keys_day|" day + 0
            print "keys_last|" (last_key > 0 ? iso(last_key) : "")
            print "keys_cut|" cut + 0
        } else {
            print "0|3|uses_records|" records + 0
            print "0|2|uses_sources|" sources + 0
            print "0|1|uses_cut|" cut + 0
            for (who in count) {
                print "1|" count[who] "|" who "|" count[who] "|" iso(first[who]) "|" iso(last_at[who]) "|" ports[who] "|" names[who]
            }
        }
    }'
}

# decoy_table: the totals, then those who did the most different things, then the addresses of others.
decoy_table() {
    sort -t'|' -k1,1n -k2,2rn -k3,3rn -k4,4 | awk -v max=200 '
        { rank = substr($0, 1, 1); for (i = 1; i <= 3; i++) $0 = substr($0, index($0, "|") + 1) }
        rank == "0" { print; if (/^sources[|]/) all = substr($0, 9) + 0; next }
        !n { print "columns|address|count|first|last|ports|names|hours|sample|sample|sample|sample|sample" }
        n < max { n++; print "row|" $0; next }
        lines < 170 {
            others = others (others == "" ? "" : " ") substr($0, 1, index($0, "|") - 1)
            if (length(others) > 195) { print "others|" others; others = ""; lines++ }
        }
        END { if (others != "") print "others|" others; if (all > n) print "more|" all - n }'
}

# decoy_use_table: the totals of key uses, then the 100 addresses that used fake keys most often, then how many remain.
decoy_use_table() {
    sort -t'|' -k1,1n -k2,2rn -k3,3 | awk -F'|' '
        $1 == "0" { print $3 "|" $4; if ($3 == "uses_cut") print "columns|user|uses|first|last|ports|names"; next }
        { total++ }
        n < 100 { n++; print "row|" $3 "|" $4 "|" $5 "|" $6 "|" $7 "|" $8 }
        END { if (total > n) print "more|" total - n }'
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
    known=""
    if command -v last >/dev/null 2>&1; then
        known=1
        echo "columns|account|terminal|from|when"
        limited 10 last -w -i -n "$MAX_ROWS" | awk '
            NF < 5 || /^(wtmp|reboot|shutdown|runlevel)/ { next }
            { when = $4; for (i = 5; i <= NF; i++) when = when " " $i; gsub(/[|]/, "_", when); print "row|" $1 "|" $2 "|" $3 "|" when }'
    fi
    # Newer systems have no last, and it never shows who only ran a command or copied files.
    if command -v journalctl >/dev/null 2>&1; then
        known=1
        echo "columns|account over ssh, 14 days|method|from|times|last"
        limited 15 journalctl --no-pager -q -o short-iso --since "-14d" -t sshd -t sshd-session -g '^Accepted ' 2>/dev/null | awk '
            { for (i = 3; i <= 5 && $i != "Accepted"; i++); if ($i != "Accepted" || $(i + 2) != "for" || $(i + 4) != "from") next
              key = $(i + 3) "|" $(i + 1) "|" $(i + 5); if (key ~ /[|].*[|].*[|]/) next
              times[key]++; last[key] = $1 }
            END { for (key in times) print last[key] "|" key "|" times[key] }' | sort -r | awk -F'|' -v max="$MAX_ROWS" '
            ++n <= max { print "row|" $2 "|" $3 "|" $4 "|" $5 "|" $1 }
            END { if (n > max) print "more|" n - max }'
    fi
    [ -n "$known" ] || unread logins missing_tool
    ;;

tried)
    since="${ARG%%:*}"; port="${ARG#"$since"}"; port="${port#:}"
    now=$(date +%s)
    # The journal keeps what it has. A clock that jumped asks for the last minutes.
    [ "$since" -le "$now" ] || since=$((now - 600))
    short=0
    [ "$since" -ge $((now - 1209600)) ] || { since=$((now - 1209600)); short=1; }
    who="${SUDO_USER:-$(id -un)}"
    if ! command -v journalctl >/dev/null 2>&1; then
        put now "$now"; unread tried log
    else
        again=2
        while [ "$again" -gt 0 ]; do
            again=$((again - 1)); status=0
            out=$(
                {
                    # _UID and _COMM come from the system and not from the sender of a line.
                    timeout 25 nice -n 19 journalctl -q -r --no-pager -o short-unix --since "@$since" _UID=0 _COMM=sshd _COMM=sshd-session 2>/dev/null </dev/null || status=$?
                    echo "status $status"
                    # What the journal dropped because sshd wrote too much. It forgets to say so when another service is
                    # the next to write, but it drops nothing before 10000 lines in 30 seconds.
                    timeout 5 journalctl -q --no-pager -o short-unix --since "@$since" _TRANSPORT=driver MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e 2>/dev/null </dev/null | grep 'from ssh' | sed 's/.*/dropped 1/;q' || true
                    { timeout 8 nice -n 19 journalctl -q --no-pager -o short-unix --since "@$since" _SYSTEMD_UNIT=ssh.service _SYSTEMD_UNIT=sshd.service </dev/null || echo unknown; } 2>/dev/null |
                        awk '$1 == "unknown" || ++lines[int($1 / 30)] >= 5000 { print "dropped 1"; exit }'
                    # How far back the lines of the system go. The other accounts have files of their own, which can outlast
                    # these: whoever writes a lot there pushes out the login of somebody else.
                    timeout 5 journalctl -q --no-pager -o short-unix _UID=0 2>/dev/null </dev/null | head -n 1 | awk '{ print "oldest", $1 }'
                } | awk -v since="$since" -v cut="$short" -v account="$who" -v port="$port" -v per=64 -v most=3000 '
                    $1 == "status" && NF == 2 { if ($2 == 124) cut = 1; else if ($2) failed = 1; next }
                    $1 == "dropped" { cut = 1; next }
                    $1 == "oldest" && NF == 2 { oldest = $2; next }
                    # The login that asks shows that this is the journal of sshd.
                    $4 == "Accepted" && $6 == "for" && $7 == account && $8 == "from" && $10 == "port" { if (port == "" || $11 == port) own = $9; next }
                    # "Invalid user NAME from ADDRESS port NUMBER". Whoever logs in chooses NAME. One with a space in it
                    # makes more words than this. A link-local ADDRESS ends in %eth0.
                    $4 != "Invalid" || $5 != "user" || $7 != "from" || !(NF == 8 || NF == 10 && $9 == "port") { next }
                    {
                        name = $6; from = $8
                        if (length(name) < 8 || length(name) > 32 || name !~ /^[a-z][a-z0-9_-]*$/ || name !~ /[0-9][0-9][0-9][0-9][0-9][0-9][0-9]$/ || from !~ /^[0-9a-f.:]+(%[A-Za-z0-9_.-]+)?$/) next
                        key = name "|" from
                        if (!(key in times)) {
                            if (++names[from] > per || kept >= 40000) { cut = 1; next }
                            order[++kept] = key; source[kept] = from; last[key] = int($1)
                        }
                        times[key]++; first[key] = int($1)
                    }
                    END {
                        if (failed || own == "") { print "unread|tried|log"; exit }
                        if (kept > most || oldest == "" || oldest + 0 > since + 0) cut = 1
                        print "cut|" cut + 0
                        print "self|" own
                        print "columns|name|address|times|first|last"
                        # Who tries many names comes last, so that nobody can push out the one name of somebody else.
                        for (n = 1; n <= 128 && rows < most; n *= 2)
                            for (i = 1; i <= kept && rows < most; i++) {
                                m = names[source[i]]
                                if (m > n || m * 2 <= n) continue
                                k = order[i]; rows++; print "row|" k "|" times[k] "|" first[k] "|" last[k]
                            }
                    }'
            )
            case "$out" in unread*) [ "$again" -eq 0 ] || sleep 1 ;; *) again=0 ;; esac
        done
        put now "$now"; printf '%s\n' "$out"
    fi
    ;;

decoys)
    if [ ! -e "$DECOY_LIST" ] && [ ! -L "$DECOY_LIST" ]; then
        unread decoys no_list
    elif [ ! -f "$DECOY_LIST" ] || ! owner_only "$DECOY_LIST" || ! owner_only "${DECOY_LIST%/*}"; then
        unread decoys unsafe_list
    else
        exec 3>&1 # for what decoy_logs has to say besides the logs
        now=$(date +%s)
        decoy_lines "$(decoy_logs log)" "$DECOY_FILE_BYTES" "$DECOY_ALL_BYTES" "$DECOY_SECONDS" | decoy_records logs "$now" | decoy_table
        if [ -n "$(decoy_named keys)" ]; then
            decoy_lines "$(decoy_logs keys)" "$DECOY_KEY_BYTES" "$DECOY_KEY_BYTES" "$DECOY_KEY_SECONDS" | decoy_records keys "$now"
        fi
        if [ -n "$(decoy_named uses)" ]; then
            decoy_lines "$(decoy_logs uses)" "$DECOY_USE_BYTES" "$DECOY_USE_BYTES" "$DECOY_USE_SECONDS" | decoy_records uses "$now" | decoy_use_table
        fi
    fi
    ;;
esac

echo "===KYUU_LOOK_END==="
