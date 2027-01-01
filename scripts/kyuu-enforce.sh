#!/bin/sh
# KYUU kyuu-enforce — host firewall write channel
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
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
#
# op=fail2ban_off has KYUU take the place of fail2ban, and op=fail2ban_on gives it back. Both do something only where the
# owner said so with kyuu-target-init.sh --replace-fail2ban. op=off starts a fail2ban again that KYUU stopped. The answers
# to list and logins have a line fail2ban=on while it runs, fail2ban=free when KYUU may stop it, and fail2ban=kyuu while KYUU
# has stopped it.
#
# kind=block_sources blocks a list of addresses as one action:
#
#   KYUU-ENFORCE/1
#   op=apply
#   id=enf_0123456789ab
#   kind=block_sources
#   allow=198.51.100.0/24           up to 1,000 lines
#   owner=192.0.2.7                 up to 1,000 lines
#   expires=2026-12-10T08:00:00Z    the end of the action, with ttl. An address does not outlast it.
#   ttl=86400
#   sources=2                       the last field, up to 20,000. So many lines follow:
#   203.0.113.7 3600                an IPv4 address, and for how many seconds
#   2001:db8:1:2::/64 3600          or the /64 of an IPv6 address
#   end
#
# op=apply and op=renew replace the list. op=change blocks more addresses, gives those that are blocked a new end, and lets
# go those with 0 seconds. It answers not_there when this host does not hold all of the action, or holds a rule for each
# address: then apply all of it. One action has up to 60,000 addresses. A host without nft has a rule for each address up to
# 256 of them, and the sets of ipset for more, or no more where it has no ipset.
#
# An address that must not or cannot be blocked does not stop the others. The receipt has a line skip=ADDRESS,REASON for it:
# invalid, protected (loopback, link-local, multicast and the like), self (this host has it), ssh (logged in, or connected
# where logins cannot be read), allowed (allow, or a private network), owner, limit (the action is full) or no_ipv6.
# The answers to a change, and to list, inspect and logins, have a line sources=ID,NUMBER,DIGEST for each such action: how
# many addresses it blocks now, and the first 16 digits of the SHA-256 of these addresses, sorted by their bytes, one in a
# line, IPv6 as 2001:db8:1:2::. DIGEST is empty where there is no sha256sum.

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
BANNER=/etc/kyuu/fail2ban # "may-stop", or "stopped" and whether fail2ban started with the host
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
        PROC="$PATH/proc" LOCK="$PATH/lock" BANNER="$PATH/fail2ban"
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

KIND='' PROTO='' PORT='' SRC='' EXPIRES='' TTL='' SINCE='' N_SOURCES='' SOURCES=''
BACKEND="${KYUU_ENFORCE_BACKEND:-}" RATE='' BURST=''
ALLOWS='' OWNERS='' DOMAINS='' SUFFIXES='' EXCEPTS=''
N_ALLOW=0 N_OWNER=0 N_DOMAIN=0 N_EXCEPT=0
MOST=128 MOST_LINES=300
SEEN=' '

once() {
    case "$SEEN" in
        *" $1 "*) fail "duplicate_$1" ;;
    esac
    SEEN="$SEEN$1 "
}

# network VALUE: whether that is an address or a network. Those of a list of sources can be many, plan looks at them.
network() {
    if [ "$KIND" = block_sources ]; then
        case "$1" in
            '' | *[!0-9a-f.:/]*) return 1 ;;
        esac
        P_CIDR=1
    else
        parse_prefix "$1"
    fi
}

IFS= read -r line || fail no_request
[ "$line" = "KYUU-ENFORCE/1" ] || fail bad_header
ended=0
n=0
while IFS= read -r line; do
    n=$((n + 1))
    [ "$n" -le "$MOST_LINES" ] || fail too_many_lines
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
                apply | rollback | renew | change | list | inspect | logins | off | fail2ban_off | fail2ban_on) OP=$val ;;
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
                block_sources) KIND=$val MOST=1000 MOST_LINES=2010 ;;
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
            network "$val" && [ "$P_CIDR" = 1 ] || fail invalid_allow
            N_ALLOW=$((N_ALLOW + 1))
            [ "$N_ALLOW" -le "$MOST" ] || fail too_many_allow
            ALLOWS="$ALLOWS $val"
            ;;
        src)
            once src
            parse_prefix "$val" || fail invalid_src
            SRC=$val
            ;;
        owner)
            network "$val" || fail invalid_owner
            N_OWNER=$((N_OWNER + 1))
            [ "$N_OWNER" -le "$MOST" ] || fail too_many_owners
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
        sources)
            case "$val" in
                '' | *[!0-9]* | 0*) fail invalid_sources ;;
            esac
            [ "${#val}" -le 5 ] && [ "$val" -le 20000 ] || fail too_many_sources
            N_SOURCES=$val
            SOURCES=$(awk -v n="$val" 'NR <= n { print; next } { ended = $0 == "end"; exit } END { exit !ended }') || fail no_end
            ended=1
            break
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
        [ -z "$ID$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS$N_SOURCES" ] || fail unexpected_field
        ;;
    list | inspect | off | fail2ban_off | fail2ban_on)
        [ -z "$ID$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS$N_SOURCES" ] || fail unexpected_field
        ;;
    rollback)
        [ -n "$ID" ] || fail missing_id
        [ -z "$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$TTL$ALLOWS$OWNERS$DOMAINS$SUFFIXES$EXCEPTS$N_SOURCES" ] || fail unexpected_field
        ;;
    apply | renew | change)
        [ -n "$ID" ] || fail missing_id
        [ -n "$EXPIRES" ] || fail missing_expires
        [ -n "$TTL" ] || fail missing_ttl
        [ "$KIND" = block_sources ] || [ "$OP$N_SOURCES" = "${OP#change}" ] || fail unexpected_field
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
            block_sources)
                [ -n "$N_SOURCES" ] || fail missing_sources
                [ -z "$PROTO$PORT$RATE$BURST$SRC$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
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

# ssh_ports prints the ports of sshd, as far as it, systemd in its place and this session tell them.
ssh_ports() {
    echo $SSH_PORT $(sshd -T 2>/dev/null | awk 'tolower($1) == "port" { print $2 }') \
        $(systemctl show ssh.socket sshd.socket -p Listen 2>/dev/null | sed -nE 's/^Listen=(.*:)?([0-9]+) \(Stream\)$/\2/p')
}

if [ -n "$KIND" ]; then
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
SHARED='^(git|gitea|gitlab|gitolite3?|gogs|forgejo)$'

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
[ "$KIND" != block_sources ] || read_logins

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
        apply | renew | change) fail no_flock ;;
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
        *"use 'nft' tool"*) # somebody made tables of this name with nft, which iptables cannot show
            case "$(nft list ruleset 2>/dev/null || echo KYUU-)" in *KYUU-*) ;; *) return 1 ;; esac
            ;;
    esac
    fail read_failed
}

# keep_ours WHERE: adds the lines of KYUU in SAID to IPT_NOW.
keep_ours() {
    IPT_NOW="$IPT_NOW$(printf '%s\n' "$SAID" | sed -nE "/^-[NA] KYUU-(IN|OUT|FWD)( |\$)|^-A [^ ]+ -j KYUU-(IN|OUT|FWD)\$|^-A .*--comment kyuu-contain-/s/^/$1 /p")
"
}

# read_ipsets: sets IPSETS to the names of the sets of KYUU.
read_ipsets() {
    IPSETS=''
    SAID=$(ipset list -n 2>/dev/null) || return 1
    IPSETS=$(printf '%s\n' "$SAID" | grep '^kyuu[46]_')
    return 0
}

# read_rules: sets NFT and FAMS to the firewalls of this host, NFT_NOW and IPT_NOW to what they hold for KYUU. FWDS are the
# families whose forwarded traffic, as to a container, iptables can stop. IPSETS are the sets of KYUU, or none when IPSET is
# 0. HELD has a line for each address of a list that is blocked now: action, address.
# Lines of NFT_NOW: table, set NAME, filled NAME, chain NAME, rule CHAIN HANDLE TAG MATCH.
# Lines of IPT_NOW: iptables, ip6tables, or one of them with -mangle for that table, then a line of its -S.
read_rules() {
    NFT=0 NFT_NOW='' FAMS='' FWDS='' IPT_NOW='' IPSET=0 HELD=''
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
            case "$NFT_NOW" in
                *'set s4_'*)
                    HELD=$(printf '%s\n' "$SAID" | awk '
                        $1 == "set" { list = $2 ~ /^s[46]_/; id = "enf_" substr($2, 4) }
                        list && $1 == "elements" { open = 1; sub(/^[^{]*[{]/, "") }
                        open {
                            open = !/}/
                            sub(/}.*/, "")
                            n = split($0, part, ",")
                            for (i = 1; i <= n; i++) if (split(part[i], word, " ")) print id, word[1]
                        }')
                    ;;
            esac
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
    HELD="$HELD
$(ipt_rules | awk '$6 == "one" && $1 ~ /:KYUU-IN$/ { sub(/[\/].*/, "", $8); print $3, $8 }')"
    if read_ipsets; then
        IPSET=1
        for _s in $IPSETS; do
            HELD="$HELD
$(ipset save "$_s" 2>/dev/null | awk -v id="enf_${_s#kyuu?_}" '$1 == "add" { sub(/[\/].*/, "", $3); print id, $3 }')"
        done
    fi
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

# ---- a list of sources --------------------------------------------------------------------------

# own_addresses prints those of this host.
own_addresses() {
    awk '$1 == "|--" { a = $2 } /\/32 host LOCAL/ { print a }' "$PROC/net/fib_trie" 2>/dev/null
    awk '{ gsub(/..../, "&:", $1); print substr($1, 1, 39) }' "$PROC/net/if_inet6" 2>/dev/null
}

# plan MAX: prints what the request comes to, as add,ADDRESS,SECONDS and drop,ADDRESS and skip=ADDRESS,REASON, or fail CODE.
# IPv4 goes in two numbers and IPv6 in eight: not every awk can count further than 2^31. A network is looked up by its
# first bits, once for each length that there is.
plan() {
    {
        printf 'protected %s\n' $PROTECTED
        own_addresses | sed 's/^/self /'
        [ -z "$SSH_IP" ] || echo "ssh $SSH_IP"
        if [ "$LOGINS_READ" = yes ]; then
            printf '%s\n' "$LOGGED_IN" | sed 's/^open/ssh/'
        else
            printf '%s\n' "$CONNECTED" | sed 's/^/ssh /'
        fi
        printf 'allowed %s\n' $BUILTIN_ALLOW_V4 $BUILTIN_ALLOW_V6 $ALLOWS
        [ -z "$OWNERS" ] || printf 'owner %s\n' $OWNERS
        [ "$OP" != change ] || printf '%s\n' "$HELD" | sed -n "s/^$ID /held /p"
        printf 'list\n%s\n' "$SOURCES"
    } | awk -v max="$1" -v ttl="$TTL" -v fams="$FAMILIES" '
        function number(s,   v, i) {
            v = 0
            for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
            return v
        }
        # parse: puts an address into g, 16 bits in each. Returns 4 or 6, or 0 when it is none.
        function parse(a,   at, x, y, n, m, i, s) {
            if (a ~ /^[0-9.]+$/) {
                if (split(a, x, ".") != 4) return 0
                for (i = 1; i <= 4; i++) if (x[i] !~ /^[0-9][0-9]?[0-9]?$/ || x[i] ~ /^0./ || x[i] + 0 > 255) return 0
                g[1] = x[1] * 256 + x[2]
                g[2] = x[3] * 256 + x[4]
                return 4
            }
            if (a !~ /^[0-9a-f:]+$/) return 0
            at = index(a, "::")
            n = at == 1 ? 0 : split(at ? substr(a, 1, at - 1) : a, x, ":")
            m = !at || at == length(a) - 1 ? 0 : split(substr(a, at + 2), y, ":")
            if (at ? n + m > 7 : n != 8) return 0
            for (i = 1; i <= 8; i++) {
                s = i <= n ? x[i] : i > 8 - m ? y[i - 8 + m] : "0"
                if (s !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return 0
                g[i] = number(s)
            }
            return 6
        }
        function first(fam, bits,   k, i) {
            k = fam "/" bits
            for (i = 1; bits >= 16; i++) { k = k " " g[i]; bits -= 16 }
            return bits ? k " " int(g[i] / 2 ^ (16 - bits)) : k
        }
        function spare(why, net,   fam, at, bits, k) {
            at = index(net, "/")
            fam = parse(at ? substr(net, 1, at - 1) : net)
            bits = at ? substr(net, at + 1) : fam == 4 ? 32 : 128
            if (!fam || bits !~ /^[0-9]+$/ || bits + 0 > (fam == 4 ? 32 : 128)) return 0
            bits += 0
            if (bits > 64) bits = 64 # what is blocked for IPv6 is a /64
            k = first(fam, bits)
            if (!(k in reason)) reason[k] = why
            if (!((fam, bits) in known)) { known[fam, bits] = 1; long[fam, ++n_long[fam]] = bits }
            return 1
        }
        function spared(fam,   i, k) {
            for (i = 1; i <= n_long[fam]; i++) {
                k = first(fam, long[fam, i])
                if (k in reason) return reason[k]
            }
            return ""
        }
        # text: the address in g as nft and ipset print it.
        function text(fam,   s, i, n) {
            if (fam == 4) return int(g[1] / 256) "." (g[1] % 256) "." int(g[2] / 256) "." (g[2] % 256)
            for (n = 4; n && !g[n]; n--);
            for (i = 1; i <= n; i++) s = s sprintf("%x:", g[i])
            return s ":"
        }
        function skip(a, why) {
            gsub(/[^A-Za-z0-9_.:\/-]/, "_", a)
            print "skip=" substr(a, 1, 50) "," why
        }
        function drop(a) {
            if (!(a in held)) return
            print "drop," a
            delete held[a]
            size--
        }

        list { sources++ }
        !list && $1 == "list" {
            list = 1
            # Somebody whose address is blocked can have turned out to be one of the owners.
            for (a in held) if ((why = spared(parse(a))) != "") late[a] = why
            for (a in late) { drop(a); skip(a, late[a]) }
            next
        }
        !list && $1 == "held" { held[$2] = 1; size++; next }
        !list {
            if (NF < 2 || spare($1, $2) || $1 != "allowed" && $1 != "owner") next
            print "fail invalid_" ($1 == "owner" ? $1 : "allow")
            exit
        }
        {
            at = index($1, "/")
            fam = length($1) > 50 ? 0 : parse(at ? substr($1, 1, at - 1) : $1)
            if (fam == 4 ? at : substr($1, at) != "/64" || !at || g[5] + g[6] + g[7] + g[8]) fam = 0
            if (!fam || NF != 2 || $2 !~ /^[0-9]+$/ || length($2) > 6) { skip($1, "invalid"); next }
            a = text(fam)
            if (a in done) next
            done[a] = 1
            if (!($2 + 0)) { drop(a); next }
            why = spared(fam)
            if (why == "" && !index(fams, fam)) why = "no_ipv" fam
            if (why == "" && !(a in held) && size >= max) why = "limit"
            if (why != "") { if (!(a in late)) skip($1, why); drop(a); next }
            if (!(a in held)) { held[a] = 1; size++ }
            print "add," a "," ($2 + 0 < ttl + 0 ? $2 + 0 : ttl)
        }'
}

# listed: whether this host holds all of $ID, with sets that can be changed.
listed() {
    actions | grep -q "^$ID ok " || return 1
    if [ "$BACKEND" = nftables ]; then
        printf '%s\n' "$NFT_NOW" | grep -qx "set s4_$HEX"
    else
        printf '%s\n' "$IPSETS" | grep -qx "kyuu4_$HEX"
    fi
}

# kept: whether the lists of $ID are as the plan has them. An address that has little time left can be gone already.
kept() {
    { printf '%s\n' "$HELD" | sed -n "s/^$ID /held,/p"; printf '%s\n' "$PLAN"; } | awk -F, -v op="$OP" '
        $1 == "held" { held[$2] = 1; n++ }
        $1 == "drop" && ($2 in held) { wrong = 1 }
        $1 == "add" && ($2 in held) { found++ }
        $1 == "add" && !($2 in held) && $3 > 60 { wrong = 1 }
        END { exit wrong || op != "change" && found != n }'
}

# sources: a line for each action that blocks a list: how many addresses, and their digest.
sources() {
    for _id in $(printf '%s\n' "$HELD" | awk 'NF && !($1 in seen) { seen[$1] = 1; print $1 }'); do
        _sum=$(printf '%s\n' "$HELD" | sed -n "s/^$_id //p" | sort | sha256sum 2>/dev/null)
        printf 'sources=%s,%s,%.16s\n' "$_id" "$(printf '%s\n' "$HELD" | grep -c "^$_id ")" "$_sum"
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

# nft_forget [change]: the statements that remove the rules and the sets of $ID. A change leaves the list of addresses. A
# chain of an earlier KYUU goes with its last rule.
nft_forget() {
    printf '%s\n' "$NFT_NOW" | awk -v id="$ID" -v op="${1:-}" '
        $1 == "set" && $2 ~ ("_" substr(id, 5) "$") && (op != "change" || $2 !~ /^s[46]_/) { sets[++n] = $2 }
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

# nft_words WORDS: sets NFT_SET to { a, b }.
nft_words() {
    NFT_SET=''
    for _w in $1; do
        NFT_SET="$NFT_SET${NFT_SET:+, }$_w"
    done
    NFT_SET="{ $NFT_SET }"
}

# nft_list: the statements that bring PLAN into the sets of $ID. To add an address that is there does not change how long it
# stays, and one that is not there cannot be deleted. So a change adds it, deletes it and adds it again.
nft_list() {
    printf '%s\n' "$PLAN" | awk -F, -v op="$OP" -v hex="$HEX" '
        function out(set,   to) {
            to = " element inet kyuu " set "_" hex " { "
            if (op == "change" && all[set] != "") print "add" to all[set] " }\ndelete" to all[set] " }"
            if (new[set] != "") print "add" to new[set] " }"
            n[set] = 0
            all[set] = new[set] = ""
        }
        $1 == "add" || $1 == "drop" {
            set = $2 ~ /:/ ? "s6" : "s4"
            all[set] = all[set] (all[set] == "" ? "" : ", ") $2
            if ($1 == "add") new[set] = new[set] (new[set] == "" ? "" : ", ") $2 " timeout " $3 "s"
            if (++n[set] == 1000) out(set)
        }
        END { out("s4"); out("s6") }'
}

nft_apply() {
    RULES=0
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
    elif [ "$KIND" = block_sources ]; then
        NFT_ADD="$NFT_ADD
add set inet kyuu s4_$HEX { type ipv4_addr; size 65535; flags timeout; }
add set inet kyuu s6_$HEX { type ipv6_addr; size 65535; flags timeout; }"
        for _way in 'prerouting saddr' 'postrouting daddr'; do
            nft_rule insert "${_way% *}" drop "ip ${_way#* } @s4_$HEX"
            nft_rule insert "${_way% *}" drop "ip6 ${_way#* } & ffff:ffff:ffff:ffff:: @s6_$HEX"
        done
    else
        # Replies to connections that start here can arrive on the same port number.
        _at="iifname != \"lo\" fib daddr type local ct direction original $PROTO dport $PORT"
        allowed 4
        nft_words "$LIST"
        nft_rule add prerouting return "$_at ip saddr $NFT_SET"
        allowed 6
        nft_words "$LIST"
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
        nft_forget "$OP"
        printf '%s\n' "$NFT_ADD" | sed "s/@N@/$RULES/"
        [ "$KIND" != block_sources ] || nft_list
    } | nft -f - >&2
}

nft_undo() {
    _old=$(nft_forget)
    [ -z "$_old" ] || printf '%s\n' "$_old" | nft -f - >&2
}

# ---- iptables -----------------------------------------------------------------------------------

# KYUU-FWD is in the table mangle, which comes before filter: what Docker or another program accepts there never gets to a
# rule behind it. An earlier KYUU had the chain in filter, jumped to from DOCKER-USER.

# ipt_rules: one line per KYUU rule: place, number in its chain, action, expiry, number of rules, state, match. A rule for
# one address of a list has the state one, or over when that address has had its time.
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
            one = tag[4] == "one"
            state[n] = one ? "one" : "ok"
            if (tag[3] == "-") state[n] = "old"
            else if (substr($0, RSTART + 11, RLENGTH - 11) < now) state[n] = one ? "over" : "ended"
            body[n] = $0
            sub(/^-A [^ ]+ /, "", body[n])
            sub(/-m comment --comment [^ ]+ /, "", body[n])
        }
        END {
            for (i = 1; i <= n; i++) {
                if (state[i] ~ /^o(k|ne)$/ && !(place[i] in jump)) state[i] = "unused"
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
    IPT_ADD="$IPT_ADD$_line -m comment --comment \"kyuu-$ID|$EXPIRES|@N@$ONE\" -m time --datestop $DATESTOP -j $_target
"
}

# ends_in SECONDS: sets DATESTOP.
ends_in() {
    DATESTOP=$(date -u -d "@$((_now + $1))" +%Y-%m-%dT%H:%M:%S) || fail clock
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

# ipset_list brings PLAN into the sets of $ID. Those of a new list are filled first and then take the place of the old ones.
ipset_list() {
    printf '%s\n' "$PLAN" | awk -F, -v op="$OP" -v hex="$HEX" -v fams="$FAMS" '
        BEGIN {
            n = split(fams, fam, " ")
            new = op == "change" ? "" : "_new"
            type[4] = "hash:ip family inet"
            type[6] = "hash:net family inet6"
            for (i = 1; new != "" && i <= n; i++) {
                set = "kyuu" fam[i] "_" hex
                print "create " set " " type[fam[i]] " maxelem 65535 timeout 0"
                print "create " set new " " type[fam[i]] " maxelem 65535 timeout 0"
                print "flush " set new
            }
        }
        { set = ($2 ~ /:/ ? "kyuu6_" : "kyuu4_") hex new " " $2 ($2 ~ /:/ ? "/64" : "") }
        $1 == "add" { print "add " set " timeout " $3 }
        $1 == "drop" && new == "" { print "del " set }
        END {
            for (i = 1; new != "" && i <= n; i++) {
                set = "kyuu" fam[i] "_" hex
                print "swap " set new " " set "\ndestroy " set new
            }
        }' | ipset -exist restore >&2
}

# ipset_forget [all]: removes the sets of $ID. The kernel can hold on to one for a moment after its last rule has gone.
ipset_forget() {
    for _s in $IPSETS; do
        case "$_s" in
            kyuu[46]_"$HEX" | kyuu[46]_"$HEX"_new) ;;
            *) [ "${1:-}" = all ] || continue ;;
        esac
        for _try in 1 2 3 4 5; do
            ! ipset destroy "$_s" 2>/dev/null || break
            sleep 0.2 2>/dev/null
        done
    done
}

# ipsets_left: a line for each set that is still there, of $ID or, without one, of any action.
ipsets_left() {
    for _s in $IPSETS; do
        case "$_s" in
            kyuu[46]_"$HEX"*) echo "left=ipset,$_s,0" ;;
        esac
    done
}

ipt_apply() {
    RULES=0 IPT_ADD='' MISSED='' ONE=''
    _now=$(date -u +%s) || fail clock
    ends_in "$TTL"
    [ "$SETS" = 0 ] || ipset_list || return 1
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
            block_sources)
                _chains='KYUU-IN:-s:src KYUU-OUT:-d:dst'
                [ "$_fwd" = 0 ] || _chains="$_chains KYUU-FWD:-s:src KYUU-FWD:-d:dst"
                if [ "$SETS" = 1 ]; then
                    for _c in $_chains; do
                        rule "$_f" -I "${_c%%:*} 1" DROP -m set --match-set "kyuu${_f}_$HEX" "${_c##*:}"
                    done
                    continue
                fi
                ONE='|one' _last=''
                for _l in $PLAN; do
                    case "$_f$_l" in
                        4add,*:* | 6add,*.* | [46]skip=*) continue ;;
                    esac
                    _l=${_l#add,}
                    _a=${_l%,*}
                    [ "$_f" = 4 ] || _a=$_a/64
                    [ "${_l#*,}" = "$_last" ] || ends_in "${_l#*,}"
                    _last=${_l#*,}
                    for _c in $_chains; do
                        _way=${_c%:*}
                        rule "$_f" -I "${_c%%:*} 1" DROP "${_way#*:}" "$_a"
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

# actions: one line per action: ID, state, expiry, number of rules. The state is ok when all its rules are in effect, or
# were for the address that they are for. An earlier KYUU wrote none for what a host without DOCKER-USER forwards.
actions() {
    all_rules | awk -v forwards=" $FWDS " '
        { found[$3]++; expiry[$3] = $4; total[$3] = $5 }
        $6 == "over" { over[$3]++ }
        $6 !~ /^o(k|ne|ver)$/ { state[$3] = $6 }
        /^ip/ { fam = $1 ~ /^ip6/ ? 6 : 4; here[$3 " " fam] = 1 }
        /^ip[^ ]*:KYUU-FWD / { fwd[$3 " " fam] = 1 }
        END {
            for (id in found) {
                if (!(id in state)) state[id] = found[id] != total[id] ? "partial" : over[id] == found[id] ? "ended" : "ok"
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
    ipset_forget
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

# ---- fail2ban -----------------------------------------------------------------------------------

# fail2ban_state sets BANS to on or free while it runs, to kyuu when KYUU has stopped it, or to nothing.
fail2ban_state() {
    BANS=''
    command -v systemctl >/dev/null 2>&1 || return 0
    case "$(systemctl is-active fail2ban.service 2>/dev/null)" in
        active | activating | reloading)
            BANS=on
            [ ! -s "$BANNER" ] || BANS=free
            ;;
        *) ! grep -q '^stopped' "$BANNER" 2>/dev/null || BANS=kyuu ;;
    esac
}

# fail2ban_start starts a fail2ban that KYUU has stopped. One that is no longer installed is not missed.
fail2ban_start() {
    fail2ban_state
    [ "$BANS" = kyuu ] || return 0
    if ! systemctl cat fail2ban.service >/dev/null 2>&1; then
        rm -f "$BANNER"
        BANS=''
        return 0
    fi
    ! grep -q ' enabled$' "$BANNER" || systemctl enable fail2ban.service >&2
    systemctl start fail2ban.service >&2
    fail2ban_state
    [ "$BANS" = free ] || return 1
    echo may-stop > "$BANNER"
}

HEX=${ID#enf_}
if [ "$OP" = fail2ban_on ]; then
    fail2ban_start || fail fail2ban_failed
    ok ${BANS:+"fail2ban=$BANS"}
fi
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
    ! read_ipsets || ipset_forget all
    fail2ban_start || : # the list that follows says so
fi

read_rules
[ "$NFT$FAMS" != 0 ] || fail no_firewall
csv "$FAMS"
FAMILIES=$CSV
[ "$NFT" = 0 ] || FAMILIES=4,6

case "$OP" in
    apply | renew | change)
        if [ "$KIND" = block_oob_egress ] || [ "$BACKEND" = iptables ] || { [ -z "$BACKEND" ] && [ "$NFT" = 0 ]; }; then
            BACKEND=iptables
            [ -n "$FAMS" ] || fail no_iptables
            [ "$KIND" != block_source ] || has_word "$FAMS" "$S_FAM" || fail family_unavailable
            csv "$FAMS"
            FAMILIES=$CSV
        else
            BACKEND=nftables
            [ "$NFT" = 1 ] || fail no_nftables
        fi
        SETS=0
        if [ "$KIND" = block_sources ]; then
            [ "$OP" != change ] || listed || fail not_there
            _max=60000
            [ "$BACKEND" = nftables ] || [ "$IPSET" = 1 ] || _max=256
            PLAN=$(plan "$_max")
            case "$PLAN" in
                fail*) $PLAN ;;
            esac
            _skipped=$(printf '%s\n' "$PLAN" | grep '^skip=')
            _n=$(printf '%s\n' "$PLAN" | grep -c '^add,')
            if [ "$OP" = change ]; then
                [ "$BACKEND" = nftables ] || SETS=1
            elif [ "$_n" = 0 ]; then
                undo
                fail no_sources $_skipped
            elif [ "$BACKEND" = iptables ] && [ "$_n" -gt 256 ]; then
                # Once the owner has saved a rule that names a set, none of the saved rules load at the next start.
                SETS=1
            fi
        fi
        if [ "$BACKEND" = iptables ]; then
            if ! ipt_apply; then
                [ "$OP" != change ] || fail iptables_failed
                read_rules
                undo
                fail iptables_failed
            fi
            # The action can have been in the other firewall before.
            nft_undo
        else
            nft_apply || fail nft_failed
            IPT_ADD='' MISSED=''
            ipt_commit
        fi
        [ "$SETS" = 1 ] || ipset_forget
        read_rules
        if ! actions | grep -q "^$ID ok $EXPIRES " || { [ "$KIND" = block_sources ] && ! kept; }; then
            [ "$OP" = change ] || undo
            fail not_in_effect
        fi
        set -- "id=$ID" "backend=$BACKEND" "rules=$RULES" "families=$FAMILIES" "expires=$EXPIRES" ${MISSED:+"not_covered=$MISSED"}
        [ "$KIND" != block_sources ] || set -- "$@" $(sources | grep "=$ID,") $_skipped
        ok "$@"
        ;;
    rollback)
        _n=$(all_rules | grep -c " $ID ")
        undo
        _left=$(all_rules | awk -v id="$ID" '$3 == id { n[$1]++ } END { for (p in n) { c = n[p]; sub(/:/, ",", p); print "left=" p "," c } }')
        set -- $_left $(ipsets_left)
        [ "$#" = 0 ] || fail rules_left "$@"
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
        fail2ban_state
        [ -z "$BANS" ] || printf 'fail2ban=%s\n' "$BANS"
        actions | while read -r _id _state _expiry _n; do
            printf 'active=%s:%s\naction=%s,%s,%s\n' "$_id" "$_n" "$_id" "$_state" "$_expiry"
        done
        sources
        printf '%s\n' end
        exit 0
        ;;
    fail2ban_off)
        [ -s "$BANNER" ] || fail not_allowed
        fail2ban_state
        if [ "$BANS" = free ]; then
            _boot=disabled
            ! systemctl is-enabled -q fail2ban.service 2>/dev/null || _boot=enabled
            # Before the stop: whatever happens then, fail2ban_on and off know what to do.
            { echo "stopped $_boot" > "$BANNER.new" && mv -f "$BANNER.new" "$BANNER"; } 2>/dev/null || fail fail2ban_failed
            systemctl disable fail2ban.service >&2
            systemctl stop fail2ban.service >&2
            fail2ban_state
            [ "$BANS" = kyuu ] || fail fail2ban_failed
        fi
        ok ${BANS:+"fail2ban=$BANS"}
        ;;
    off)
        _left=''
        [ -z "$NFT_NOW" ] || _left="left=nftables,inet_kyuu,$(printf '%s\n' "$NFT_NOW" | grep -c '^rule ')"
        _left="$_left $(printf '%s' "$IPT_NOW" | awk '
            $2 == "-N" && $3 ~ /^KYUU-/ { n[$1 "," $3] += 0 }
            $2 == "-A" { n[$1 "," $3]++ }
            END { for (c in n) print "left=" c "," n[c] }')"
        set -- $_left $(ipsets_left)
        [ "$#" = 0 ] || fail rules_left "$@"
        ok "families=$FAMILIES"
        ;;
esac
