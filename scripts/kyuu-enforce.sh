#!/bin/sh
# KYUU kyuu-enforce — host firewall write channel
# SPDX-License-Identifier: Apache-2.0
#
# Installed as /usr/local/sbin/kyuu-enforce by `kyuu-target-init.sh --enforce` and run through
# `sudo -n` from the forced command of the kyuu-enforce SSH user. Reads one KYUU-ENFORCE/1 request
# on stdin and prints one KYUU-ENFORCE-RECEIPT/1 receipt on stdout.
#
# Manages only the nftables table "inet kyuu" and the iptables chains KYUU-IN, KYUU-OUT (jumped to from INPUT and OUTPUT)
# and KYUU-FWD (from FORWARD of the table mangle), for IPv4 and IPv6. A rule goes into nftables where the host has it.
# block_oob_egress looks for names inside packets, which only iptables does.
#
# Every rule carries kyuu-<action ID>|<expiry>|<number of rules of the action> as its comment, and the kernel ends it
# by itself: in nftables with the timeout of the set f_<action>, in iptables with xt_time --datestop. The request says
# how many seconds that is, so the clocks of KYUU and of this host need not agree. A change is read back before the
# receipt says ok. op=off also removes the rules that contain.sh put into INPUT, OUTPUT and FORWARD.
#
# op=logins changes nothing. It tells who is logged in over SSH and from where a key was used, so that KYUU does not block
# the people who run this host.

set -u
set -f
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export LC_ALL

RECEIPT_HEADER="KYUU-ENFORCE-RECEIPT/1"
OP=none
ID=''
PROC=/proc
LOCK=/run/kyuu-enforce.lock
[ -d /run ] || LOCK=/var$LOCK

# answer STATUS: begins the receipt. time is the clock of this host, by which iptables ends its rules.
answer() {
    printf '%s\n' "$RECEIPT_HEADER" "op=$OP" "status=$1" "time=$(date -u +%s)"
}

# fail CODE [LINE...]
fail() {
    answer error
    printf 'error=%s\n' "$1"
    shift
    [ -z "$ID" ] || printf 'id=%s\n' "$ID"
    for _line in "$@"; do
        printf '%s\n' "$_line"
    done
    printf '%s\n' end
    exit 1
}

[ "$#" -eq 0 ] || fail unexpected_args

if [ "$(id -u)" -ne 0 ]; then
    if [ -n "${KYUU_ENFORCE_TEST_BIN:-}" ]; then
        PATH="$KYUU_ENFORCE_TEST_BIN"
        PROC="$PATH/proc" LOCK="$PATH/lock"
    else
        fail not_root
    fi
fi
export PATH

# When the connection of KYUU breaks, nothing may keep the lock for good: not a process that spins, and not another program
# that has the lock of iptables (-w 10).
ulimit -t 60 2>/dev/null

[ "$((4294967295 + 1))" = 4294967296 ] || fail shell_arith

PROTECTED="127.0.0.0/8 0.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 ::1/128 ::/128 fe80::/10 ff00::/8 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 ::/96"
# 100.64.0.0/10 is what Tailscale uses, and some clouds for their health checks.
BUILTIN_ALLOW_V4="127.0.0.0/8 10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16"
BUILTIN_ALLOW_V6="::1/128 fc00::/7"

# ---- validation helpers -------------------------------------------------------------------------

valid_id() {
    case "$1" in
        enf_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
    esac
    return 1
}

valid_port() {
    case "$1" in
        '' | *[!0-9]* | 0*) return 1 ;;
    esac
    [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}

valid_rate() {
    case "$1" in
        '' | *[!0-9]* | 0*) return 1 ;;
    esac
    [ "${#1}" -le 6 ] && [ "$1" -le 100000 ]
}

valid_domain() {
    [ "${#1}" -le 120 ] || return 1
    case "$1" in
        *.*) ;;
        *) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
}

hexdig() {
    case "$1" in
        10) D=a ;; 11) D=b ;; 12) D=c ;; 13) D=d ;; 14) D=e ;; 15) D=f ;;
        *) D=$1 ;;
    esac
}

hex2() {
    hexdig $(($1 / 16))
    _h2=$D
    hexdig $(($1 % 16))
    H2=$_h2$D
}

# ip4_parse A.B.C.D: sets V4 to the address as an integer.
ip4_parse() {
    case "$1" in
        *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    _oldifs=$IFS
    IFS=.
    set -- $1
    IFS=$_oldifs
    [ "$#" -eq 4 ] || return 1
    for _o in "$@"; do
        case "$_o" in
            '' | *[!0-9]* | 0?*) return 1 ;;
        esac
        [ "${#_o}" -le 3 ] && [ "$_o" -le 255 ] || return 1
    done
    V4=$((($1 << 24) + ($2 << 16) + ($3 << 8) + $4))
}

# ip6_groups LIST: appends the 4-digit groups of a colon-separated list to G6, counting them in GN.
ip6_groups() {
    [ -n "$1" ] || return 0
    _oldifs=$IFS
    IFS=:
    set -- $1
    IFS=$_oldifs
    for _g in "$@"; do
        case "$_g" in
            '' | ?????*) return 1 ;;
            ?) _g=000$_g ;;
            ??) _g=00$_g ;;
            ???) _g=0$_g ;;
        esac
        G6=$G6$_g
        GN=$((GN + 1))
    done
}

# ip6_parse ADDR: sets V6 to the address as 32 lowercase hex digits. Lowercase text only, no zone.
ip6_parse() {
    case "$1" in
        '' | *[!0-9a-f:]* | *:::* | *::*::*) return 1 ;;
        :[!:]* | *[!:]:) return 1 ;;
    esac
    G6='' GN=0
    case "$1" in
        *::*)
            _head=${1%%::*}
            _tail=${1#*::}
            ip6_groups "$_head" || return 1
            _hv=$G6 _hn=$GN
            G6='' GN=0
            ip6_groups "$_tail" || return 1
            _missing=$((8 - _hn - GN))
            [ "$_missing" -ge 1 ] || return 1
            _zeros=''
            while [ "$_missing" -gt 0 ]; do
                _zeros=${_zeros}0000
                _missing=$((_missing - 1))
            done
            V6=$_hv$_zeros$G6
            ;;
        *)
            ip6_groups "$1" || return 1
            [ "$GN" -eq 8 ] || return 1
            V6=$G6
            ;;
    esac
}

# ip6_mask HEX BITS: sets M6 to HEX with every bit past BITS cleared.
ip6_mask() {
    _rest=$1 _bits=$2 M6=''
    while [ -n "$_rest" ]; do
        _c=${_rest%"${_rest#?}"}
        _rest=${_rest#?}
        if [ "$_bits" -ge 4 ]; then
            M6=$M6$_c
            _bits=$((_bits - 4))
        elif [ "$_bits" -gt 0 ]; then
            hexdig $((0x$_c & ((15 << (4 - _bits)) & 15)))
            M6=$M6$D
            _bits=0
        else
            M6=${M6}0
        fi
    done
}

# parse_prefix ADDR[/BITS]: sets P_FAM, P_NET, P_BITS and P_CIDR (1 when /BITS was given).
# Host bits must be zero.
parse_prefix() {
    _addr=${1%%/*}
    P_CIDR=0
    _b=''
    if [ "$_addr" != "$1" ]; then
        P_CIDR=1
        _b=${1#*/}
        case "$_b" in
            '' | *[!0-9]* | 0?*) return 1 ;;
        esac
        [ "${#_b}" -le 3 ] || return 1
    fi
    if ip4_parse "$_addr"; then
        P_FAM=4
        [ -n "$_b" ] || _b=32
        [ "$_b" -le 32 ] || return 1
        P_BITS=$_b
        _m=$(((0xffffffff << (32 - _b)) & 0xffffffff))
        [ $((V4 & _m)) -eq "$V4" ] || return 1
        P_NET=$V4
    elif ip6_parse "$_addr"; then
        P_FAM=6
        [ -n "$_b" ] || _b=128
        [ "$_b" -le 128 ] || return 1
        P_BITS=$_b
        ip6_mask "$V6" "$_b"
        [ "$M6" = "$V6" ] || return 1
        P_NET=$V6
    else
        return 1
    fi
}

# overlaps FAM NET1 BITS1 NET2 BITS2
overlaps() {
    _k=$3
    [ "$5" -lt "$_k" ] && _k=$5
    if [ "$1" = 4 ]; then
        _m=$(((0xffffffff << (32 - _k)) & 0xffffffff))
        [ $(($2 & _m)) -eq $(($4 & _m)) ]
    else
        ip6_mask "$2" "$_k"
        _a=$M6
        ip6_mask "$4" "$_k"
        [ "$_a" = "$M6" ]
    fi
}

fam_of() {
    case "$1" in
        *:*) FAM=6 ;;
        *) FAM=4 ;;
    esac
}

valid_time() {
    case "$1" in
        [0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]Z) return 0 ;;
    esac
    return 1
}

# ---- request ------------------------------------------------------------------------------------

KIND='' PROTO='' PORT='' SRC='' EXPIRES='' TTL='' SINCE=''
BACKEND="${KYUU_ENFORCE_BACKEND:-}" RATE='' BURST=''
ALLOWS='' OWNERS='' DOMAINS='' SUFFIXES='' EXCEPTS=''
N_ALLOW=0 N_OWNER=0 N_DOMAIN=0 N_EXCEPT=0
SEEN=' '

once() {
    case "$SEEN" in
        *" $1 "*) fail "duplicate_$1" ;;
    esac
    SEEN="$SEEN$1 "
}

IFS= read -r line || fail no_request
[ "$line" = "KYUU-ENFORCE/1" ] || fail bad_header
ended=0
n=0
while IFS= read -r line; do
    n=$((n + 1))
    [ "$n" -le 200 ] || fail too_many_lines
    if [ "$line" = end ]; then
        ended=1
        break
    fi
    case "$line" in
        *=*) ;;
        *) fail invalid_line ;;
    esac
    key=${line%%=*}
    val=${line#*=}
    case "$key" in
        op)
            once op
            case "$val" in
                apply | rollback | renew | list | inspect | logins | off) OP=$val ;;
                *) fail invalid_op ;;
            esac
            ;;
        backend)
            once backend
            case "$val" in
                iptables | nftables) BACKEND=$val ;;
                *) fail invalid_backend ;;
            esac
            ;;
        id)
            once id
            valid_id "$val" || fail invalid_id
            ID=$val
            ;;
        kind)
            once kind
            case "$val" in
                restrict_service_port | rate_limit_port | block_oob_egress | block_source) KIND=$val ;;
                *) fail invalid_kind ;;
            esac
            ;;
        proto)
            once proto
            case "$val" in
                tcp | udp) PROTO=$val ;;
                *) fail invalid_proto ;;
            esac
            ;;
        port)
            once port
            valid_port "$val" || fail invalid_port
            PORT=$val
            ;;
        rate)
            once rate
            valid_rate "$val" || fail invalid_rate
            RATE=$val
            ;;
        burst)
            once burst
            valid_rate "$val" || fail invalid_burst
            BURST=$val
            ;;
        allow)
            parse_prefix "$val" || fail invalid_allow
            [ "$P_CIDR" = 1 ] || fail invalid_allow
            N_ALLOW=$((N_ALLOW + 1))
            [ "$N_ALLOW" -le 32 ] || fail too_many_allow
            ALLOWS="$ALLOWS $val"
            ;;
        src)
            once src
            parse_prefix "$val" || fail invalid_src
            SRC=$val
            ;;
        owner)
            parse_prefix "$val" || fail invalid_owner
            N_OWNER=$((N_OWNER + 1))
            [ "$N_OWNER" -le 32 ] || fail too_many_owners
            OWNERS="$OWNERS $val"
            ;;
        domain | suffix)
            valid_domain "$val" || fail invalid_domain
            N_DOMAIN=$((N_DOMAIN + 1))
            [ "$N_DOMAIN" -le 32 ] || fail too_many_domains
            if [ "$key" = domain ]; then
                DOMAINS="$DOMAINS $val"
            else
                SUFFIXES="$SUFFIXES $val"
            fi
            ;;
        except)
            valid_domain "$val" || fail invalid_domain
            N_EXCEPT=$((N_EXCEPT + 1))
            [ "$N_EXCEPT" -le 32 ] || fail too_many_excepts
            EXCEPTS="$EXCEPTS $val"
            ;;
        expires)
            once expires
            valid_time "$val" || fail invalid_expires
            EXPIRES=$val
            ;;
        ttl)
            once ttl
            case "$val" in
                '' | *[!0-9]* | 0*) fail invalid_ttl ;;
            esac
            [ "${#val}" -le 6 ] && [ "$val" -le 605400 ] || fail invalid_ttl
            TTL=$val
            ;;
        since)
            once since
            case "$val" in
                '' | *[!0-9]* | 0*) fail invalid_since ;;
            esac
            [ "${#val}" -le 7 ] && [ "$val" -le 2592000 ] || fail invalid_since
            SINCE=$val
            ;;
        *)
            fail unknown_key
            ;;
    esac
done
[ "$ended" = 1 ] || fail no_end

case "$OP" in
    none)
        fail missing_op
        ;;
    logins)
        [ -n "$SINCE" ] || fail missing_since
        [ -z "$ID$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    list | inspect | off)
        [ -z "$ID$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    rollback)
        [ -n "$ID" ] || fail missing_id
        [ -z "$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    apply | renew)
        [ -n "$ID" ] || fail missing_id
        [ -n "$EXPIRES" ] || fail missing_expires
        [ -n "$TTL" ] || fail missing_ttl
        case "$KIND" in
            restrict_service_port)
                [ "$PROTO" = tcp ] && [ -n "$PORT" ] || fail missing_port
                [ -z "$RATE$BURST$SRC$OWNERS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            rate_limit_port)
                [ -n "$PROTO" ] && [ -n "$PORT" ] && [ -n "$RATE" ] && [ -n "$BURST" ] || fail missing_rate_limit
                [ -z "$SRC$OWNERS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_source)
                [ -n "$SRC" ] || fail missing_src
                [ -z "$PROTO$PORT$RATE$BURST$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_oob_egress)
                [ -n "$DOMAINS$SUFFIXES" ] || fail missing_domain
                [ -z "$PROTO$PORT$RATE$BURST$ALLOWS$OWNERS$SRC" ] || fail unexpected_field
                ;;
            *)
                fail missing_kind
                ;;
        esac
        ;;
esac

# ---- SSH session guard --------------------------------------------------------------------------

# SESSION is the connection by which KYUU has logged in for this request: address and port. Where KYUU runs this text on
# its own machine there is none, and SSH_CLIENT is that of whoever started it, maybe long ago.
SSH_IP='' SSH_PORT='' SSH_SET=0 SESSION=''
if [ -n "${SSH_CLIENT:-}" ]; then
    SSH_SET=1
    case "$0" in
        */*) SESSION=unknown ;;
    esac
    set -- $SSH_CLIENT
    if [ "$#" -eq 3 ] && valid_port "$3"; then
        _ip=$1
        case "$_ip" in
            ::ffff:*.*) _ip=${_ip#::ffff:} ;;
        esac
        if parse_prefix "$_ip" && [ "$P_CIDR" = 0 ]; then
            SSH_IP=$_ip
            SSH_PORT=$3
            SESSION=${SESSION:+$_ip $2}
        fi
    fi
    set --
fi

# ssh_ports prints the ports of sshd, as far as it and this session tell them.
ssh_ports() {
    echo $SSH_PORT $(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }')
}

if [ "$OP" = apply ] || [ "$OP" = renew ]; then
    if [ "$SSH_SET" = 1 ] && [ -z "$SSH_IP" ]; then
        fail ssh_client_unparsed
    fi
    case "$KIND" in
        restrict_service_port | rate_limit_port)
            for _p in 22 $(ssh_ports); do
                [ "$PORT" != "$_p" ] || fail ssh_port
            done
            ;;
        block_source)
            parse_prefix "$SRC"
            S_FAM=$P_FAM S_NET=$P_NET S_BITS=$P_BITS
            if [ "$S_FAM" = 4 ]; then
                [ "$S_BITS" -ge 8 ] || fail too_broad
            else
                [ "$S_BITS" -ge 32 ] || fail too_broad
            fi
            for _p in $PROTECTED; do
                parse_prefix "$_p"
                [ "$P_FAM" = "$S_FAM" ] || continue
                if overlaps "$S_FAM" "$S_NET" "$S_BITS" "$P_NET" "$P_BITS"; then
                    fail protected_range
                fi
            done
            if [ -n "$SSH_IP" ]; then
                parse_prefix "$SSH_IP"
                if [ "$P_FAM" = "$S_FAM" ] && overlaps "$S_FAM" "$S_NET" "$S_BITS" "$P_NET" "$P_BITS"; then
                    fail ssh_client
                fi
            fi
            ;;
    esac
fi

# ---- SSH logins ---------------------------------------------------------------------------------

# Whoever has an account on a code host logs in there with a key and one of these names.
SHARED='^(git|gitea|gitlab|gogs|forgejo)$'

# ssh_connections: a line for every connection to sshd: address, port. And one for each process of sshd that has it, with
# its title.
ssh_connections() {
    _found=$(ss -Htnp state established 2>/dev/null) || return 1
    _ports=$(ssh_ports)
    printf '%s\n' "$_found" | awk -v ports=" ${_ports:-22} " '
        {
            port = $3
            sub(/.*:/, "", port)
            if (!index(ports, " " port " ")) next # a connection that a login forwards
            peer = far = $4
            sub(/.*:/, "", far)
            sub(/:[0-9]+$/, "", peer)
            gsub(/[][]/, "", peer)
            if (peer ~ /[.]/) sub(/^::ffff:/, "", peer)
            if (peer ~ /[^0-9a-f.:]/) next
            print peer, far, 0
            while (match($0, /"sshd[^"]*",pid=[0-9]+/)) {
                pid = substr($0, RSTART, RLENGTH)
                sub(/.*=/, "", pid)
                print peer, far, pid
                $0 = substr($0, RSTART + RLENGTH)
            }
        }' | while read -r _peer _far _pid; do
        _title=''
        [ "$_pid" = 0 ] || _title=$(tr '\0' ' ' 2>/dev/null <"$PROC/$_pid/cmdline")
        echo "$_peer $_far $_title"
    done
}

# read_logins: sets LOGGED_IN to a line for every SSH login that is open now: open, address, port, account. LOGINS_READ is
# no when that cannot be told: ss is missing, or it does not show an sshd that has the connections.
read_logins() {
    CONNECTED='' LOGGED_IN='' LOGINS_READ=no
    for _look in first second; do
        CONNECTED=$(ssh_connections) || return 0
        LOGGED_IN=$(printf '%s\n' "$CONNECTED" | awk -v session="$SESSION" -v shared="$SHARED" '
            NF < 2 { next }
            { c = $1 " " $2 }
            NF == 2 { all++; next }
            { known++ }
            # The title of an sshd process ends in ] until somebody has logged in.
            /\]/ || $3 !~ /^sshd(-session)?:$/ { next }
            {
                sub(/@.*/, "", $4)
                if (c == session) here = 1
                if ($4 !~ shared) print "open", c, $4
            }
            END { exit !(session != "" ? here : known || !all) }') && LOGINS_READ=yes && return 0
        # ss looks at the processes first. A connection that came after that has none.
    done
}

# logins: the open logins, and those with a key of the last $SINCE seconds, one line for each address, way and account:
# address, way, account, seconds since the login, open or over. Two lines before that say whether they could be read.
logins() {
    read_logins
    {
        printf '%s\n' "$LOGGED_IN"
        # Written by the kernel and not by the sender of a line, _UID and _COMM show that a line is from sshd.
        timeout 15 journalctl -q -r --no-pager -o short-unix --since "-${SINCE}s" _UID=0 _COMM=sshd _COMM=sshd-session 2>/dev/null </dev/null
        echo "status $?"
    } | awk -v now="$(date +%s)" -v session="$SESSION" -v open_read="$LOGINS_READ" -v shared="$SHARED" '
        function add(line) { if (++lines <= 200) out[lines] = line }
        function clean(account) {
            gsub(/[^A-Za-z0-9_.-]/, "_", account)
            return substr(account, 1, 32)
        }
        $1 == "open" { conn[++n] = $2 " " $3; addr[n] = $2; account[n] = $4; next }
        $1 == "status" { status = $2; next }
        $4 == "Accepted" && $6 == "for" && $8 == "from" && $10 == "port" {
            read = 1
            way = $5 ~ /^(publickey|hostbased|gssapi.*)$/ ? "key" : "password"
            age = int(now - $1)
            if (age < 0) age = 0
            if (!(($9 " " $11) in how)) { how[$9 " " $11] = way; since[$9 " " $11] = age }
            if (way == "key" && $7 !~ shared && !(($9 " " $7) in seen)) {
                seen[$9 " " $7] = 1
                over[++m] = $9 "," way "," clean($7) "," age ",over"
            }
        }
        END {
            # KYUU has just logged in: a journal without that login is not the one of sshd.
            log_read = status == 124 ? "cut" : status != 0 || (session != "" && !read) ? "no" : "yes"
            print "open_logins=" open_read
            print "login_log=" log_read
            for (i = 1; i <= n; i++) {
                c = conn[i]
                add(addr[i] "," (c in how ? how[c] : "unknown") "," clean(account[i]) "," (c in how ? since[c] : "") ",open")
            }
            for (i = 1; i <= m; i++) add(over[i])
            for (i = 1; i <= lines && i <= 200; i++) print "login=" out[i]
        }'
}

# Reading the journal can take a while. No change of the firewall has to wait for it.
[ "$OP" != logins ] || LOGINS=$(logins)

# ---- firewall -----------------------------------------------------------------------------------

# locked SECONDS: waits until no other request is under way. The flock of busybox cannot do that by itself.
locked() {
    _left=$(($1 * 5))
    until flock -n 9 2>/dev/null; do
        [ "$_left" -gt 0 ] || return 1
        if sleep 0.2 2>/dev/null; then
            _left=$((_left - 1))
        else
            sleep 1
            _left=$((_left - 5))
        fi
    done
}

if ! command -v flock >/dev/null 2>&1; then
    # Two changes could mix. An undo and a stop have to work all the same.
    case "$OP" in
        apply | renew) fail no_flock ;;
    esac
elif [ -w "${LOCK%/*}" ]; then
    exec 9>"$LOCK"
    # The emergency stop does not wait for a change that hangs.
    locked 10 || [ "$OP" = off ] || locked 20 || fail busy
fi

bin_for() {
    if [ "$1" = 6 ]; then
        BIN=ip6tables
    else
        BIN=iptables
    fi
}

has_word() {
    case " $1 " in
        *" $2 "*) return 0 ;;
    esac
    return 1
}

# reads COMMAND...: keeps a listing in SAID, and fails when this kernel does not have that firewall. When it has one that
# does not answer, nothing can be said about its rules.
reads() {
    SAID=''
    command -v "$1" >/dev/null 2>&1 || return 1
    SAID=$("$@" 2>/dev/null) && return 0
    case "$("$@" 2>&1)" in
        *"not supported"* | *"nvalid argument"* | *"does not exist"* | *"need to insmod"* | *"ncompatible with this kernel"*) return 1 ;;
    esac
    fail read_failed
}

# keep_ours WHERE: adds the lines of KYUU in SAID to IPT_NOW.
keep_ours() {
    IPT_NOW="$IPT_NOW$(printf '%s\n' "$SAID" | sed -nE "/^-[NA] KYUU-(IN|OUT|FWD)( |\$)|^-A [^ ]+ -j KYUU-(IN|OUT|FWD)\$|^-A .*--comment kyuu-contain-/s/^/$1 /p")
"
}

# read_rules: sets NFT and FAMS to the firewalls of this host, NFT_NOW and IPT_NOW to what they hold for KYUU. FWDS are the
# families whose forwarded traffic, as to a container, iptables can stop.
# Lines of NFT_NOW: table, set NAME, filled NAME, chain NAME, rule CHAIN HANDLE TAG MATCH.
# Lines of IPT_NOW: iptables, ip6tables, or one of them with -mangle for that table, then a line of its -S.
read_rules() {
    NFT=0 NFT_NOW='' FAMS='' FWDS='' IPT_NOW=''
    if reads nft list tables; then
        NFT=1
        if printf '%s\n' "$SAID" | grep -qx 'table inet kyuu'; then
            reads nft -a list table inet kyuu || fail read_failed
            NFT_NOW=$(printf '%s\n' "$SAID" | awk '
                NR == 1 { print "table" }
                $1 == "set" || $1 == "meter" { set = $2; print "set", set }
                $1 == "elements" { print "filled", set }
                $1 == "chain" { chain = $2; print "chain", chain }
                match($0, /comment "kyuu-enf_[^"]*"/) {
                    tag = substr($0, RSTART + 14, RLENGTH - 15)
                    body = substr($0, 1, RSTART - 1)
                    sub(/ meta nfproto @f_[0-9a-f]+/, "", body)
                    match($0, /# handle [0-9]+$/)
                    print "rule", chain, substr($0, RSTART + 9), tag, body
                }')
        fi
    fi
    for _f in 4 6; do
        bin_for "$_f"
        reads "$BIN" -w 10 -S || continue
        FAMS="$FAMS $_f"
        keep_ours "$BIN"
        reads "$BIN" -w 10 -t mangle -S || continue
        FWDS="$FWDS $_f"
        keep_ours "$BIN-mangle"
    done
}

# allowed FAM: sets LIST to the networks that keep a restricted or limited port.
allowed() {
    if [ "$1" = 4 ]; then
        LIST=$BUILTIN_ALLOW_V4
    else
        LIST=$BUILTIN_ALLOW_V6
    fi
    for _a in $ALLOWS $SSH_IP; do
        fam_of "$_a"
        [ "$FAM" != "$1" ] || LIST="$LIST $_a"
    done
}

# owners FAM: sets LIST to the addresses of the owner inside the blocked network.
owners() {
    LIST=''
    for _own in $OWNERS; do
        parse_prefix "$_own"
        if [ "$P_FAM" = "$1" ] && overlaps "$P_FAM" "$S_NET" "$S_BITS" "$P_NET" "$P_BITS"; then
            LIST="$LIST $_own"
        fi
    done
}

# ---- nftables -----------------------------------------------------------------------------------

# Both chains come before the address of a container replaces the one of the host, so a port is the port that visitors
# use. One transaction changes the rules of one action and leaves all others alone.
NFT_TABLE='table inet kyuu {
  chain prerouting { type filter hook prerouting priority -150; policy accept; }
  chain postrouting { type filter hook postrouting priority -150; policy accept; }
}'

# nft_rules: one line per KYUU rule: place, handle, action, expiry, number of rules, state, match.
nft_rules() {
    printf '%s\n' "$NFT_NOW" | awk '
        $1 == "filled" { running[$2] = 1 }
        $1 == "rule" {
            split($4 "|-|-", tag, "|")
            state = "ended"
            if (tag[3] == "-") state = "old"
            else if (("f_" substr(tag[1], 5)) in running) state = "ok"
            place = "nftables:" $2 " " $3
            $1 = $2 = $3 = $4 = ""
            print place, tag[1], tag[2], tag[3], state, $0
        }'
}

# nft_forget: the statements that remove the rules and the sets of $ID. A chain of an earlier KYUU goes with its last rule.
nft_forget() {
    printf '%s\n' "$NFT_NOW" | awk -v id="$ID" '
        $1 == "set" && $2 ~ ("_" substr(id, 5) "$") { sets[++n] = $2 }
        $1 == "chain" && $2 != "prerouting" && $2 != "postrouting" { rest[$2] = 0 }
        $1 != "rule" { next }
        { split($4, tag, "|") }
        tag[1] == id { print "delete rule inet kyuu " $2 " handle " $3; next }
        { rest[$2]++ }
        END {
            for (i = 1; i <= n; i++) print "delete set inet kyuu " sets[i]
            for (c in rest) if (rest[c] == 0) print "flush chain inet kyuu " c "\ndelete chain inet kyuu " c
        }'
}

# nft_rule VERB CHAIN TARGET MATCH: adds one rule to NFT_ADD.
nft_rule() {
    RULES=$((RULES + 1))
    NFT_ADD="$NFT_ADD
$1 rule inet kyuu $2 $4 meta nfproto @f_$HEX $3 comment \"kyuu-$ID|$EXPIRES|@N@\""
}

# nft_list WORDS: sets NFT_SET to { a, b }.
nft_list() {
    NFT_SET=''
    for _w in $1; do
        NFT_SET="$NFT_SET${NFT_SET:+, }$_w"
    done
    NFT_SET="{ $NFT_SET }"
}

nft_apply() {
    HEX=${ID#enf_} RULES=0
    NFT_ADD="add set inet kyuu f_$HEX { type nf_proto; flags timeout; }
add element inet kyuu f_$HEX { ipv4 timeout ${TTL}s, ipv6 timeout ${TTL}s }"
    if [ "$KIND" = block_source ]; then
        _ip=ip
        [ "$S_FAM" = 4 ] || _ip=ip6
        nft_rule insert prerouting drop "$_ip saddr $SRC"
        nft_rule insert postrouting drop "$_ip daddr $SRC"
        # What the owner has open goes on, above the block.
        owners "$S_FAM"
        for _o in $LIST; do
            nft_rule insert prerouting return "$_ip saddr $_o ct state established,related"
            nft_rule insert postrouting return "$_ip daddr $_o ct state established,related"
        done
    else
        # Replies to connections that start here can arrive on the same port number.
        _at="iifname != \"lo\" fib daddr type local ct direction original $PROTO dport $PORT"
        allowed 4
        nft_list "$LIST"
        nft_rule add prerouting return "$_at ip saddr $NFT_SET"
        allowed 6
        nft_list "$LIST"
        nft_rule add prerouting return "$_at ip6 saddr $NFT_SET"
        if [ "$KIND" = restrict_service_port ]; then
            nft_rule add prerouting drop "$_at"
        else
            # Only connections that begin count: a page with many files is one visitor.
            for _v in 4:ip 6:ip6; do
                NFT_ADD="$NFT_ADD
add set inet kyuu r${_v%:*}_$HEX { type ipv${_v%:*}_addr; size 65535; flags dynamic,timeout; timeout 1m; }"
                nft_rule add prerouting drop "$_at ct state new update @r${_v%:*}_$HEX { ${_v#*:} saddr limit rate over $RATE/second burst $BURST packets }"
            done
        fi
    fi
    {
        printf '%s\n' "$NFT_TABLE"
        nft_forget
        printf '%s\n' "$NFT_ADD" | sed "s/@N@/$RULES/"
    } | nft -f - >&2
}

nft_undo() {
    _old=$(nft_forget)
    [ -z "$_old" ] || printf '%s\n' "$_old" | nft -f - >&2
}

# ---- iptables -----------------------------------------------------------------------------------

# KYUU-FWD is in the table mangle, which comes before filter: what Docker or another program accepts there never gets to a
# rule behind it. An earlier KYUU had the chain in filter, jumped to from DOCKER-USER.

# ipt_rules: one line per KYUU rule: place, number in its chain, action, expiry, number of rules, state, match.
ipt_rules() {
    printf '%s\n' "$IPT_NOW" | awk -v now="$(date -u +%Y-%m-%dT%H:%M:%S)" '
        { bin = $1; sub(/^[^ ]+ /, "") }
        $1 != "-A" { next }
        $3 == "-j" { jump[bin ":" $4] = 1 }
        { chain = bin ":" $2; number[chain]++ }
        match($0, /--comment "?kyuu-enf_[^" ]*/) {
            split(substr($0, RSTART, RLENGTH) "|-|-", tag, "|")
            sub(/.*kyuu-/, "", tag[1])
            match($0, /--datestop [^ ]+/)
            n++
            place[n] = chain
            head[n] = number[chain] " " tag[1] " " tag[2] " " tag[3]
            state[n] = "ok"
            if (tag[3] == "-") state[n] = "old"
            else if (substr($0, RSTART + 11, RLENGTH - 11) < now) state[n] = "ended"
            body[n] = $0
            sub(/^-A [^ ]+ /, "", body[n])
            sub(/-m comment --comment [^ ]+ /, "", body[n])
        }
        END {
            for (i = 1; i <= n; i++) {
                if (state[i] == "ok" && !(place[i] in jump)) state[i] = "unused"
                print place[i], head[i], state[i], body[i]
            }
        }'
}

# ipt_commit: replaces the rules of $ID by those in IPT_ADD, with one transaction for each table. One that fails does not
# keep the others.
ipt_commit() {
    _held=$(ipt_rules) _failed=0
    for _f in $FAMS; do
        bin_for "$_f"
        for _t in filter mangle; do
            _at=$BIN _pairs='INPUT:KYUU-IN OUTPUT:KYUU-OUT'
            [ "$_t" = filter ] || _at=$BIN-mangle _pairs=FORWARD:KYUU-FWD
            _new=$(printf '%s' "$IPT_ADD" | sed -n "s/^$_f $_t //p")
            _old=$(printf '%s\n' "$_held" | awk -v id="$ID" -v at="$_at:" 'index($1, at) == 1 && $3 == id { print "-D", substr($1, length(at) + 1), $2 }' | sort -k2,2 -k3,3rn)
            [ -n "$_new$_old" ] || continue
            {
                echo "*$_t"
                [ -z "$_new" ] || for _pair in $_pairs; do
                    printf '%s' "$IPT_NOW" | grep -qx -e "$_at -N ${_pair#*:}" || echo "-N ${_pair#*:}"
                    printf '%s' "$IPT_NOW" | grep -qx -e "$_at -A ${_pair%:*} -j ${_pair#*:}" || echo "-I ${_pair%:*} 1 -j ${_pair#*:}"
                done
                [ -z "$_old" ] || printf '%s\n' "$_old"
                [ -z "$_new" ] || printf '%s\n' "$_new"
                echo COMMIT
            } | "$BIN-restore" -w 10 -n >&2 || _failed=1
        done
    done
    return "$_failed"
}

# rule FAM VERB CHAIN TARGET MATCH...: adds one rule to IPT_ADD.
rule() {
    RULES=$((RULES + 1))
    _t=filter
    [ "${3%% *}" != KYUU-FWD ] || _t=mangle
    _line="$1 $_t $2 $3" _target=$4
    shift 4
    for _w in "$@"; do
        case "$_w" in
            *[\ \|]*) _w="\"$_w\"" ;;
        esac
        _line="$_line $_w"
    done
    IPT_ADD="$IPT_ADD$_line -m comment --comment \"kyuu-$ID|$EXPIRES|@N@\" -m time --datestop $DATESTOP -j $_target
"
}

# oob_rule FAM CHAIN TARGET PROTO PORT FLAG PATTERN
oob_rule() {
    if [ "$2" = KYUU-FWD ]; then
        rule "$1" -A "$2" "$3" -p "$4" --dport "$5" -m conntrack ! --ctstate DNAT --ctdir ORIGINAL \
            -m string --algo bm "$6" "$7" --icase
    else
        rule "$1" -A "$2" "$3" -p "$4" --dport "$5" -m string --algo bm "$6" "$7" --icase
    fi
}

# dns_rules FAM CHAIN TARGET DOMAIN: matches the name in DNS wire format, e.g. |07|example|03|com|00|.
dns_rules() {
    _rest=$4 _q=''
    while :; do
        _label=${_rest%%.*}
        hex2 "${#_label}"
        _q="$_q|$H2|$_label"
        case "$_rest" in
            *.*) _rest=${_rest#*.} ;;
            *) break ;;
        esac
    done
    _q="$_q|00|"
    oob_rule "$1" "$2" "$3" udp 53 --hex-string "$_q"
    oob_rule "$1" "$2" "$3" tcp 53 --hex-string "$_q"
}

# port_rules FAM CHAIN MATCH...: the rules of a restricted or limited port in one chain.
port_rules() {
    _pf=$1 _pc=$2
    shift 2
    allowed "$_pf"
    for _a in $LIST; do
        rule "$_pf" -A "$_pc" RETURN "$@" -s "$_a"
    done
    if [ "$KIND" = rate_limit_port ]; then
        # Only connections that begin count, as above.
        set -- "$@" -m conntrack --ctstate NEW -m hashlimit --hashlimit-above "$RATE/sec" --hashlimit-burst "$BURST" \
            --hashlimit-mode srcip --hashlimit-name "k_${ID#enf_}"
    fi
    rule "$_pf" -A "$_pc" DROP "$@"
}

ipt_apply() {
    RULES=0 IPT_ADD='' MISSED=''
    _now=$(date -u +%s) && DATESTOP=$(date -u -d "@$((_now + TTL))" +%Y-%m-%dT%H:%M:%S) || fail clock
    for _f in $FAMS; do
        [ "$KIND" != block_source ] || [ "$_f" = "$S_FAM" ] || continue
        _fwd=1
        has_word "$FWDS" "$_f" || _fwd=0 MISSED=forwarded
        case "$KIND" in
            block_source)
                _chains='KYUU-IN:-s KYUU-OUT:-d'
                [ "$_fwd" = 0 ] || _chains="$_chains KYUU-FWD:-s KYUU-FWD:-d"
                for _c in $_chains; do
                    rule "$_f" -I "${_c%:*} 1" DROP "${_c#*:}" "$SRC"
                done
                # What the owner has open goes on, above the block.
                owners "$_f"
                for _o in $LIST; do
                    for _c in $_chains; do
                        rule "$_f" -I "${_c%:*} 1" RETURN "${_c#*:}" "$_o" -m conntrack --ctstate ESTABLISHED,RELATED
                    done
                done
                ;;
            restrict_service_port | rate_limit_port)
                # Replies to connections that start here can arrive on the same port number.
                port_rules "$_f" KYUU-IN -p "$PROTO" --dport "$PORT" ! -i lo -m conntrack --ctdir ORIGINAL
                [ "$_fwd" = 0 ] || port_rules "$_f" KYUU-FWD -p "$PROTO" -m conntrack --ctstate DNAT \
                    --ctorigdstport "$PORT" --ctdir ORIGINAL
                ;;
            block_oob_egress)
                _chains=KYUU-OUT
                [ "$_fwd" = 0 ] || _chains="KYUU-OUT KYUU-FWD"
                for _c in $_chains; do
                    for _e in $EXCEPTS; do
                        dns_rules "$_f" "$_c" RETURN "$_e"
                        oob_rule "$_f" "$_c" RETURN tcp 443 --string "$_e"
                        oob_rule "$_f" "$_c" RETURN tcp 80 --string "Host: $_e"
                    done
                    for _d in $DOMAINS; do
                        dns_rules "$_f" "$_c" DROP "$_d"
                        oob_rule "$_f" "$_c" DROP tcp 443 --string ".$_d"
                        hex2 "${#_d}"
                        oob_rule "$_f" "$_c" DROP tcp 443 --hex-string "|0000$H2|$_d"
                        oob_rule "$_f" "$_c" DROP tcp 80 --string ".$_d"
                        oob_rule "$_f" "$_c" DROP tcp 80 --string "Host: $_d"
                    done
                    for _d in $SUFFIXES; do
                        dns_rules "$_f" "$_c" DROP "$_d"
                        oob_rule "$_f" "$_c" DROP tcp 443 --string ".$_d"
                        oob_rule "$_f" "$_c" DROP tcp 80 --string ".$_d"
                    done
                done
                ;;
        esac
    done
    IPT_ADD=$(printf '%s' "$IPT_ADD" | sed "s/@N@/$RULES/")
    ipt_commit
}

# ---- operations ---------------------------------------------------------------------------------

# all_rules prints the KYUU rules of both firewalls.
all_rules() {
    nft_rules
    ipt_rules
}

# actions: one line per action: ID, state, expiry, number of rules. The state is ok when all its rules are in effect. An
# earlier KYUU wrote none for what a host without DOCKER-USER forwards.
actions() {
    all_rules | awk -v forwards=" $FWDS " '
        { found[$3]++; expiry[$3] = $4; total[$3] = $5 }
        $6 != "ok" { state[$3] = $6 }
        /^ip/ { fam = $1 ~ /^ip6/ ? 6 : 4; here[$3 " " fam] = 1 }
        /^ip[^ ]*:KYUU-FWD / { fwd[$3 " " fam] = 1 }
        END {
            for (id in found) {
                if (!(id in state)) state[id] = found[id] == total[id] ? "ok" : "partial"
                for (fam = 4; fam <= 6; fam += 2) {
                    k = id " " fam
                    if (state[id] == "ok" && (k in here) && !(k in fwd) && index(forwards, " " fam " ")) state[id] = "partial"
                }
                print id, state[id], expiry[id], found[id]
            }
        }' | sort
}

# undo removes the rules of $ID from both firewalls and reads them again.
undo() {
    IPT_ADD=''
    nft_undo
    ipt_commit
    read_rules
}

csv() {
    CSV=''
    for _w in $1; do
        CSV="$CSV${CSV:+,}$_w"
    done
}

ok() {
    answer ok
    for _kv in "$@"; do
        printf '%s\n' "$_kv"
    done
    printf '%s\n' end
    exit 0
}

if [ "$OP" = off ]; then
    # Every step is tried, whatever became of the one before. The lists afterwards tell what is left.
    ! command -v nft >/dev/null 2>&1 || nft delete table inet kyuu 2>/dev/null
    for _f in 4 6; do
        bin_for "$_f"
        command -v "$BIN" >/dev/null 2>&1 || continue
        for _way in 'filter INPUT KYUU-IN' 'filter OUTPUT KYUU-OUT' 'filter DOCKER-USER KYUU-FWD' 'mangle FORWARD KYUU-FWD'; do
            set -- $_way
            _i=0
            while [ "$_i" -lt 32 ] && "$BIN" -w 10 -t "$1" -D "$2" -j "$3" >/dev/null 2>&1; do
                _i=$((_i + 1))
            done
            "$BIN" -w 10 -t "$1" -F "$3" >/dev/null 2>&1 && "$BIN" -w 10 -t "$1" -X "$3" >&2
        done
        # The blocks of contain.sh, and those of --auto-contain up to 0.7.1.
        "$BIN" -w 10 -S 2>/dev/null | grep -F -e '--comment kyuu-contain-' | while read -r _ _rule; do
            "$BIN" -w 10 -D $_rule >&2
        done
    done
fi

read_rules
[ "$NFT$FAMS" != 0 ] || fail no_firewall
csv "$FAMS"
FAMILIES=$CSV
[ "$NFT" = 0 ] || FAMILIES=4,6

case "$OP" in
    apply | renew)
        if [ "$KIND" = block_oob_egress ] || [ "$BACKEND" = iptables ] || { [ -z "$BACKEND" ] && [ "$NFT" = 0 ]; }; then
            BACKEND=iptables
            [ -n "$FAMS" ] || fail no_iptables
            [ "$KIND" != block_source ] || has_word "$FAMS" "$S_FAM" || fail family_unavailable
            csv "$FAMS"
            FAMILIES=$CSV
            if ! ipt_apply; then
                read_rules
                undo
                fail iptables_failed
            fi
            # The action can have been in the other firewall before.
            nft_undo
        else
            BACKEND=nftables
            [ "$NFT" = 1 ] || fail no_nftables
            nft_apply || fail nft_failed
            IPT_ADD='' MISSED=''
            ipt_commit
        fi
        read_rules
        if ! actions | grep -q "^$ID ok $EXPIRES "; then
            undo
            fail not_in_effect
        fi
        ok "id=$ID" "backend=$BACKEND" "rules=$RULES" "families=$FAMILIES" "expires=$EXPIRES" ${MISSED:+"not_covered=$MISSED"}
        ;;
    rollback)
        _n=$(all_rules | grep -c " $ID ")
        undo
        _left=$(all_rules | awk -v id="$ID" '$3 == id { n[$1]++ } END { for (p in n) { c = n[p]; sub(/:/, ",", p); print "left=" p "," c } }')
        [ -z "$_left" ] || fail rules_left $_left
        ok "id=$ID" "rules=$_n" "families=$FAMILIES"
        ;;
    list | inspect | logins)
        _backend=''
        [ "$NFT" = 0 ] || _backend=nftables
        [ -z "$FAMS" ] || _backend="$_backend${_backend:+,}iptables"
        answer ok
        printf '%s\n' "backend=$_backend" "families=$FAMILIES"
        if [ "$OP" = inspect ]; then
            all_rules | awk '{
                place = $1; id = $3; expiry = $4 == "-" ? "" : $4
                $1 = $2 = $3 = $4 = $5 = $6 = ""
                gsub(/[^A-Za-z0-9_.,:\/ +!=@{}-]/, " ")
                gsub(/  +/, " ")
                sub(/^ /, "")
                sub(/^[a-z0-9-]+:/, "", place)
                printf "rule=%s|%s|%s|%s\n", id, place, substr($0, 1, 120), expiry
            }'
        fi
        [ "$OP" != logins ] || printf '%s\n' "$LOGINS"
        actions | while read -r _id _state _expiry _n; do
            printf 'active=%s:%s\naction=%s,%s,%s\n' "$_id" "$_n" "$_id" "$_state" "$_expiry"
        done
        printf '%s\n' end
        exit 0
        ;;
    off)
        _left=''
        [ -z "$NFT_NOW" ] || _left="left=nftables,inet_kyuu,$(printf '%s\n' "$NFT_NOW" | grep -c '^rule ')"
        _left="$_left $(printf '%s' "$IPT_NOW" | awk '
            $2 == "-N" && $3 ~ /^KYUU-/ { n[$1 "," $3] += 0 }
            $2 == "-A" { n[$1 "," $3]++ }
            END { for (c in n) print "left=" c "," n[c] }')"
        set -- $_left
        [ "$#" = 0 ] || fail rules_left "$@"
        ok "families=$FAMILIES"
        ;;
esac
