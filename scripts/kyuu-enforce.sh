#!/bin/sh
# KYUU kyuu-enforce — host firewall write channel
# SPDX-License-Identifier: Apache-2.0
#
# Installed as /usr/local/sbin/kyuu-enforce by `kyuu-target-init.sh --enforce` and run through
# `sudo -n` from the forced command of the kyuu-enforce SSH user. Reads one KYUU-ENFORCE/1 request
# on stdin and prints one KYUU-ENFORCE-RECEIPT/1 receipt on stdout.
#
# Manages only the KYUU-IN, KYUU-FWD and KYUU-OUT chains (jumped to from INPUT, DOCKER-USER when
# present, and OUTPUT) for IPv4 and IPv6. Every rule carries the action ID as a comment and an
# xt_time --datestop, so it stops matching at its expiry.

set -u
set -f
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export LC_ALL

RECEIPT_HEADER="KYUU-ENFORCE-RECEIPT/1"
OP=none
ID=''

fail() {
    if [ -n "$ID" ]; then
        printf '%s\n' "$RECEIPT_HEADER" "op=$OP" "status=error" "error=$1" "id=$ID" "end"
    else
        printf '%s\n' "$RECEIPT_HEADER" "op=$OP" "status=error" "error=$1" "end"
    fi
    exit 1
}

[ "$#" -eq 0 ] || fail unexpected_args

if [ "$(id -u)" -ne 0 ]; then
    if [ -n "${KYUU_ENFORCE_TEST_BIN:-}" ]; then
        PATH="$KYUU_ENFORCE_TEST_BIN:$PATH"
    else
        fail not_root
    fi
elif [ -d /run ] && command -v flock >/dev/null 2>&1; then
    if exec 9>/run/kyuu-enforce.lock; then
        flock -w 30 9 || fail busy
    fi
fi
export PATH

[ "$((4294967295 + 1))" = 4294967296 ] || fail shell_arith

PROTECTED="127.0.0.0/8 0.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 ::1/128 ::/128 fe80::/10 ff00::/8 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 ::/96"
BUILTIN_ALLOW_V4="127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
BUILTIN_ALLOW_V6="::1/128 fc00::/7"
CHAINS="KYUU-IN KYUU-OUT KYUU-FWD"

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

# to_epoch YYYY-MM-DDTHH:MM:SSZ: sets EPOCH.
to_epoch() {
    case "$1" in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
        *) return 1 ;;
    esac
    _oldifs=$IFS
    IFS='-T:Z'
    set -- $1
    IFS=$_oldifs
    _y=$1 _mo=${2#0} _d=${3#0} _hh=${4#0} _mi=${5#0} _ss=${6#0}
    [ "$_y" -ge 1970 ] && [ "$_y" -le 2037 ] || return 1
    [ "$_mo" -ge 1 ] && [ "$_mo" -le 12 ] && [ "$_d" -ge 1 ] && [ "$_d" -le 31 ] || return 1
    [ "$_hh" -le 23 ] && [ "$_mi" -le 59 ] && [ "$_ss" -le 59 ] || return 1
    [ "$_mo" -le 2 ] && _y=$((_y - 1))
    _era=$((_y / 400))
    _yoe=$((_y - _era * 400))
    _doy=$(((153 * ((_mo + 9) % 12) + 2) / 5 + _d - 1))
    _doe=$((_yoe * 365 + _yoe / 4 - _yoe / 100 + _doy))
    EPOCH=$(((_era * 146097 + _doe - 719468) * 86400 + _hh * 3600 + _mi * 60 + _ss))
}

# ---- request ------------------------------------------------------------------------------------

KIND='' PROTO='' PORT='' SRC='' EXPIRES=''
BACKEND="${KYUU_ENFORCE_BACKEND:-}" RATE='' BURST=''
ALLOWS='' DOMAINS='' SUFFIXES='' EXCEPTS=''
N_ALLOW=0 N_DOMAIN=0 N_EXCEPT=0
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
                apply | rollback | renew | list | inspect | off) OP=$val ;;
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
            to_epoch "$val" || fail invalid_expires
            EXPIRES=$val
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
    list | inspect | off)
        [ -z "$ID$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    rollback)
        [ -n "$ID" ] || fail missing_id
        [ -z "$KIND$PROTO$PORT$RATE$BURST$SRC$EXPIRES$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    apply | renew)
        [ -n "$ID" ] || fail missing_id
        [ -n "$EXPIRES" ] || fail missing_expires
        case "$KIND" in
            restrict_service_port)
                [ "$PROTO" = tcp ] && [ -n "$PORT" ] || fail missing_port
                [ -z "$RATE$BURST$SRC$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            rate_limit_port)
                [ -n "$PROTO" ] && [ -n "$PORT" ] && [ -n "$RATE" ] && [ -n "$BURST" ] || fail missing_rate_limit
                [ -z "$SRC$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_source)
                [ -n "$SRC" ] || fail missing_src
                [ -z "$PROTO$PORT$RATE$BURST$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_oob_egress)
                [ -n "$DOMAINS$SUFFIXES" ] || fail missing_domain
                [ -z "$PROTO$PORT$RATE$BURST$ALLOWS$SRC" ] || fail unexpected_field
                ;;
            *)
                fail missing_kind
                ;;
        esac
        ;;
esac

# ---- SSH session guard --------------------------------------------------------------------------

SSH_IP='' SSH_PORT='' SSH_SET=0
if [ -n "${SSH_CLIENT:-}" ]; then
    SSH_SET=1
    set -- $SSH_CLIENT
    if [ "$#" -eq 3 ] && valid_port "$3"; then
        _ip=$1
        case "$_ip" in
            ::ffff:*.*) _ip=${_ip#::ffff:} ;;
        esac
        if parse_prefix "$_ip" && [ "$P_CIDR" = 0 ]; then
            SSH_IP=$_ip
            SSH_PORT=$3
        fi
    fi
    set --
fi

if [ "$OP" = apply ] || [ "$OP" = renew ]; then
    to_epoch "$EXPIRES"
    exp=$EPOCH
    now=$(date -u +%s)
    case "$now" in
        '' | *[!0-9]*) fail clock ;;
    esac
    [ "$exp" -gt "$now" ] || fail expired
    [ "$exp" -le $((now + 604800 + 600)) ] || fail expires_too_far
    DATESTOP=${EXPIRES%Z}

    if [ "$SSH_SET" = 1 ] && [ -z "$SSH_IP" ]; then
        fail ssh_client_unparsed
    fi
    case "$KIND" in
        restrict_service_port | rate_limit_port)
            [ "$PORT" != 22 ] || fail ssh_port
            [ "$PORT" != "$SSH_PORT" ] || fail ssh_port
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

# ---- firewall -----------------------------------------------------------------------------------

bin_for() {
    if [ "$1" = 6 ]; then
        BIN=ip6tables
    else
        BIN=iptables
    fi
}

FAMS='' DOCKER=''
probe_families() {
    FAMS=''
    for _f in 4 6; do
        bin_for "$_f"
        if command -v "$BIN" >/dev/null 2>&1 && "$BIN" -w -n -L INPUT >/dev/null 2>&1; then
            FAMS="$FAMS $_f"
        fi
    done
}

detect_families() {
    probe_families
    [ -n "$FAMS" ] || fail no_iptables
}

ensure_chains() {
    bin_for "$1"
    for _pair in INPUT:KYUU-IN OUTPUT:KYUU-OUT; do
        _parent=${_pair%%:*} _chain=${_pair#*:}
        "$BIN" -w -N "$_chain" >/dev/null 2>&1
        "$BIN" -w -C "$_parent" -j "$_chain" >/dev/null 2>&1 ||
            "$BIN" -w -I "$_parent" 1 -j "$_chain" >&2 || return 1
    done
    if "$BIN" -w -n -L DOCKER-USER >/dev/null 2>&1; then
        "$BIN" -w -N KYUU-FWD >/dev/null 2>&1
        "$BIN" -w -C DOCKER-USER -j KYUU-FWD >/dev/null 2>&1 ||
            "$BIN" -w -I DOCKER-USER 1 -j KYUU-FWD >&2 || return 1
        DOCKER="$DOCKER $1"
    fi
}

# delete_id: removes every rule tagged kyuu-$ID from the KYUU chains, counting them in DELETED.
DELETED=0
delete_id() {
    _rc=0
    for _f in $FAMS; do
        bin_for "$_f"
        for _chain in $CHAINS; do
            _nums=$("$BIN" -w -n -L "$_chain" --line-numbers 2>/dev/null |
                awk -v tag="/* kyuu-$ID */" 'index($0, tag) { print $1 }' | sort -rn)
            for _n in $_nums; do
                case "$_n" in
                    '' | *[!0-9]*) continue ;;
                esac
                if "$BIN" -w -D "$_chain" "$_n" >&2; then
                    DELETED=$((DELETED + 1))
                else
                    _rc=1
                fi
            done
        done
    done
    return "$_rc"
}

RULES=0
# rule FAM VERB CHAIN POS TARGET MATCH...
rule() {
    bin_for "$1"
    _verb=$2 _chain=$3 _pos=$4 _target=$5
    shift 5
    if [ "$_pos" = 1 ]; then
        set -- "$BIN" -w "$_verb" "$_chain" 1 "$@"
    else
        set -- "$BIN" -w "$_verb" "$_chain" "$@"
    fi
    "$@" -m comment --comment "kyuu-$ID" -m time --datestop "$DATESTOP" -j "$_target" >&2 || return 1
    RULES=$((RULES + 1))
}

# oob_rule FAM CHAIN TARGET PROTO PORT FLAG PATTERN
oob_rule() {
    if [ "$2" = KYUU-FWD ]; then
        rule "$1" -A "$2" 0 "$3" -p "$4" --dport "$5" -m conntrack ! --ctstate DNAT --ctdir ORIGINAL \
            -m string --algo bm "$6" "$7" --icase
    else
        rule "$1" -A "$2" 0 "$3" -p "$4" --dport "$5" -m string --algo bm "$6" "$7" --icase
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
    oob_rule "$1" "$2" "$3" udp 53 --hex-string "$_q" || return 1
    oob_rule "$1" "$2" "$3" tcp 53 --hex-string "$_q"
}

has_word() {
    case " $1 " in
        *" $2 "*) return 0 ;;
    esac
    return 1
}

add_rules() {
    for _f in $FAMS; do
        _fwd=0
        has_word "$DOCKER" "$_f" && _fwd=1
        case "$KIND" in
            block_source)
                [ "$_f" = "$S_FAM" ] || continue
                rule "$_f" -I KYUU-IN 1 DROP -s "$SRC" || return 1
                rule "$_f" -I KYUU-OUT 1 DROP -d "$SRC" || return 1
                if [ "$_fwd" = 1 ]; then
                    rule "$_f" -I KYUU-FWD 1 DROP -s "$SRC" || return 1
                    rule "$_f" -I KYUU-FWD 1 DROP -d "$SRC" || return 1
                fi
                ;;
            restrict_service_port)
                if [ "$_f" = 4 ]; then
                    _list=$BUILTIN_ALLOW_V4
                else
                    _list=$BUILTIN_ALLOW_V6
                fi
                for _a in $ALLOWS; do
                    fam_of "$_a"
                    [ "$FAM" = "$_f" ] && _list="$_list $_a"
                done
                if [ -n "$SSH_IP" ]; then
                    fam_of "$SSH_IP"
                    [ "$FAM" = "$_f" ] && _list="$_list $SSH_IP"
                fi
                for _a in $_list; do
                    rule "$_f" -A KYUU-IN 0 RETURN -p tcp --dport "$PORT" -s "$_a" || return 1
                done
                rule "$_f" -A KYUU-IN 0 DROP -p tcp --dport "$PORT" || return 1
                if [ "$_fwd" = 1 ]; then
                    for _a in $_list; do
                        rule "$_f" -A KYUU-FWD 0 RETURN -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$PORT" \
                            --ctdir ORIGINAL -s "$_a" || return 1
                    done
                    rule "$_f" -A KYUU-FWD 0 DROP -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$PORT" \
                        --ctdir ORIGINAL || return 1
                fi
                ;;
            rate_limit_port)
                if [ "$_f" = 4 ]; then
                    _list=$BUILTIN_ALLOW_V4
                else
                    _list=$BUILTIN_ALLOW_V6
                fi
                for _a in $ALLOWS; do
                    fam_of "$_a"
                    [ "$FAM" = "$_f" ] && _list="$_list $_a"
                done
                if [ -n "$SSH_IP" ]; then
                    fam_of "$SSH_IP"
                    [ "$FAM" = "$_f" ] && _list="$_list $SSH_IP"
                fi
                _hlname="k_${ID#enf_}"
                for _a in $_list; do
                    rule "$_f" -A KYUU-IN 0 RETURN -p "$PROTO" --dport "$PORT" -s "$_a" || return 1
                done
                rule "$_f" -A KYUU-IN 0 DROP -p "$PROTO" --dport "$PORT" \
                    -m hashlimit --hashlimit-above "$RATE/sec" --hashlimit-burst "$BURST" \
                    --hashlimit-mode srcip --hashlimit-name "$_hlname" || return 1
                if [ "$_fwd" = 1 ]; then
                    for _a in $_list; do
                        rule "$_f" -A KYUU-FWD 0 RETURN -p "$PROTO" -m conntrack --ctstate DNAT --ctorigdstport "$PORT" \
                            --ctdir ORIGINAL -s "$_a" || return 1
                    done
                    rule "$_f" -A KYUU-FWD 0 DROP -p "$PROTO" -m conntrack --ctstate DNAT --ctorigdstport "$PORT" \
                        --ctdir ORIGINAL -m hashlimit --hashlimit-above "$RATE/sec" --hashlimit-burst "$BURST" \
                        --hashlimit-mode srcip --hashlimit-name "$_hlname" || return 1
                fi
                ;;
            block_oob_egress)
                _chains=KYUU-OUT
                [ "$_fwd" = 1 ] && _chains="KYUU-OUT KYUU-FWD"
                for _c in $_chains; do
                    for _e in $EXCEPTS; do
                        dns_rules "$_f" "$_c" RETURN "$_e" || return 1
                        oob_rule "$_f" "$_c" RETURN tcp 443 --string "$_e" || return 1
                        oob_rule "$_f" "$_c" RETURN tcp 80 --string "Host: $_e" || return 1
                    done
                    for _d in $DOMAINS; do
                        dns_rules "$_f" "$_c" DROP "$_d" || return 1
                        oob_rule "$_f" "$_c" DROP tcp 443 --string ".$_d" || return 1
                        hex2 "${#_d}"
                        oob_rule "$_f" "$_c" DROP tcp 443 --hex-string "|0000$H2|$_d" || return 1
                        oob_rule "$_f" "$_c" DROP tcp 80 --string ".$_d" || return 1
                        oob_rule "$_f" "$_c" DROP tcp 80 --string "Host: $_d" || return 1
                    done
                    for _d in $SUFFIXES; do
                        dns_rules "$_f" "$_c" DROP "$_d" || return 1
                        oob_rule "$_f" "$_c" DROP tcp 443 --string ".$_d" || return 1
                        oob_rule "$_f" "$_c" DROP tcp 80 --string ".$_d" || return 1
                    done
                done
                ;;
        esac
    done
}

csv() {
    _out=''
    for _w in $1; do
        _out="${_out:+$_out,}$_w"
    done
    CSV=$_out
}

ok() {
    printf '%s\n' "$RECEIPT_HEADER" "op=$OP" "status=ok"
    for _kv in "$@"; do
        printf '%s\n' "$_kv"
    done
    printf '%s\n' end
    exit 0
}

# ---- nftables atomic backend --------------------------------------------------------------------

NFT_DIR=''
NFT_TMP=''
cleanup_nft_tmp() {
    [ -n "$NFT_DIR" ] && rm -rf "$NFT_DIR" 2>/dev/null || true
}
trap cleanup_nft_tmp EXIT

use_nftables() {
    if [ "$KIND" = block_oob_egress ]; then
        return 1
    fi
    if [ "$BACKEND" = nftables ]; then
        command -v nft >/dev/null 2>&1 || fail no_nftables
        return 0
    fi
    if [ "$BACKEND" = iptables ]; then
        return 1
    fi
    # Emergency off with empty backend clears BOTH nftables and iptables below.
    if [ "$OP" = off ]; then
        return 1
    fi
    # Auto: prefer iptables if present (preserves existing host chains), else native nftables.
    if command -v iptables >/dev/null 2>&1 && iptables -w -n -L INPUT >/dev/null 2>&1; then
        return 1
    fi
    if command -v nft >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

nft_commit_atomic() {
    _stage=$1
    _snap="$NFT_DIR/snap.nft"
    _has_snap=0
    if nft list table inet kyuu >"$_snap" 2>/dev/null && [ -s "$_snap" ]; then
        _has_snap=1
    fi
    if ! nft -c -f "$_stage" >&2; then
        fail nft_syntax_failed
    fi
    if ! nft -f "$_stage" >&2; then
        if [ "$_has_snap" = 1 ]; then
            {
                printf 'table inet kyuu {}\nflush table inet kyuu\n'
                cat "$_snap"
            } | nft -f - >/dev/null 2>&1 || true
        fi
        fail nft_commit_failed
    fi
}

nft_extract_chain() {
    # Print existing non-expired kyuu-* rules from snapshot file $1, chain $2, excluding ID $3, given now epoch $4.
    _cur_file=$1 _chain=$2 _skip_id=$3 _now_s=$4
    [ -s "$_cur_file" ] || return 0
    awk -v ch="$_chain" -v skip="kyuu-$_skip_id" '
        /^[[:space:]]*chain[[:space:]]+/ {
            in_ch = ($2 == ch)
            next
        }
        in_ch && /^[[:space:]]*}/ { in_ch = 0; next }
        in_ch && match($0, /comment "kyuu-enf_[0-9a-f]+(\|[^"]*)?"/) {
            tag = substr($0, RSTART + 9, RLENGTH - 10)
            split(tag, parts, "|")
            if (skip != "kyuu-" && parts[1] == skip) next
            sub(/^[[:space:]]+/, "    ")
            ex = parts[2]
            if (ex == "") ex = "-"
            printf "%s\n%s\n", ex, $0
        }
    ' "$_cur_file" | while IFS= read -r _rule_exp && IFS= read -r _rule_line; do
        if [ "$_rule_exp" != "-" ] && to_epoch "$_rule_exp"; then
            [ "$EPOCH" -gt "$_now_s" ] || continue
        fi
        printf '%s\n' "$_rule_line"
    done
}

nft_collect_retained_ids() {
    # Extract space-padded kyuu rule IDs (" enf_... ") referenced in preserved chain rules.
    printf '%s\n%s\n%s\n' "$1" "$2" "$3" | awk '
        match($0, /comment "kyuu-enf_[0-9a-f]+/) {
            id = substr($0, RSTART + 14, RLENGTH - 14)
            if (!seen[id]++) printf " %s", id
        }
        END { print " " }
    '
}

nft_extract_sets() {
    # Preserve table-level set/meter declarations for retained non-expired rule IDs,
    # omitting runtime dynamic `elements = { ... }` lines so staged reloads pass `nft -c -f`.
    _cur_file=$1 _retained=$2
    [ -s "$_cur_file" ] || return 0
    awk -v retained="$_retained" '
        !in_set && /^[[:space:]]*(set|meter)[[:space:]]+kf?[46]_[0-9a-f]+[[:space:]]*\{/ {
            name = $2
            sub(/^kf?[46]_/, "", name)
            keep = (index(retained, " enf_" name " ") > 0)
            in_set = 1
            in_elems = 0
            if (keep) {
                sub(/^[[:space:]]+/, "  ")
                print
            }
            next
        }
        in_set {
            if (in_elems) {
                if ($0 ~ /\}/) in_elems = 0
                next
            }
            if ($0 ~ /^[[:space:]]*elements[[:space:]]*=/) {
                if ($0 !~ /\}/) in_elems = 1
                next
            }
            if ($0 ~ /^[[:space:]]*\}/) {
                if (keep) print "  }"
                in_set = 0
                keep = 0
                next
            }
            if (keep) {
                sub(/^[[:space:]]+/, "    ")
                print
            }
        }
    ' "$_cur_file"
}

nft_build_allow_csv() {
    _fam=$1
    if [ "$_fam" = 4 ]; then
        _list=$BUILTIN_ALLOW_V4
    else
        _list=$BUILTIN_ALLOW_V6
    fi
    for _a in $ALLOWS; do
        fam_of "$_a"
        [ "$FAM" = "$_fam" ] && _list="$_list $_a"
    done
    if [ -n "$SSH_IP" ]; then
        fam_of "$SSH_IP"
        [ "$FAM" = "$_fam" ] && _list="$_list $SSH_IP"
    fi
    _out=''
    for _w in $_list; do
        _out="${_out:+$_out, }$_w"
    done
    NFT_ALLOW=$_out
}

nft_render_table() {
    _mode=$1 # apply | rollback
    umask 077
    NFT_DIR=$(mktemp -d /tmp/kyuu-nft.XXXXXX) || fail tmp_failed
    NFT_TMP="$NFT_DIR/stage.nft"
    _cur="$NFT_DIR/cur.nft"
    nft list table inet kyuu >"$_cur" 2>/dev/null || :
    _now_s=$(date -u +%s)
    case "$_now_s" in
        '' | *[!0-9]*) fail clock ;;
    esac

    _ssh_ports=22
    if [ -n "$SSH_PORT" ] && [ "$SSH_PORT" != 22 ]; then
        _ssh_ports="22, $SSH_PORT"
    fi
    _prev_in=$(nft_extract_chain "$_cur" input "$ID" "$_now_s")
    _prev_out=$(nft_extract_chain "$_cur" output "$ID" "$_now_s")
    _prev_fwd=$(nft_extract_chain "$_cur" forward "$ID" "$_now_s")
    _retained_ids=$(nft_collect_retained_ids "$_prev_in" "$_prev_out" "$_prev_fwd")
    _prev_sets=$(nft_extract_sets "$_cur" "$_retained_ids")

    _new_in='' _new_out='' _new_fwd=''
    RULES=0
    if [ "$_mode" = apply ]; then
        _cmt="kyuu-$ID|$EXPIRES"
        case "$KIND" in
            block_source)
                _nf=ip
                [ "$S_FAM" = 6 ] && _nf=ip6
                _new_in="    $_nf saddr $SRC drop comment \"$_cmt\""
                _new_out="    $_nf daddr $SRC drop comment \"$_cmt\""
                _new_fwd=$(printf '    %s saddr %s drop comment "%s"\n    %s daddr %s drop comment "%s"' "$_nf" "$SRC" "$_cmt" "$_nf" "$SRC" "$_cmt")
                RULES=4
                ;;
            restrict_service_port)
                nft_build_allow_csv 4; _a4=$NFT_ALLOW
                nft_build_allow_csv 6; _a6=$NFT_ALLOW
                _new_in=$(printf '    ip saddr { %s } tcp dport %s return comment "%s"\n    ip6 saddr { %s } tcp dport %s return comment "%s"\n    tcp dport %s drop comment "%s"' "$_a4" "$PORT" "$_cmt" "$_a6" "$PORT" "$_cmt" "$PORT" "$_cmt")
                _new_fwd=$_new_in
                RULES=6
                ;;
            rate_limit_port)
                nft_build_allow_csv 4; _a4=$NFT_ALLOW
                nft_build_allow_csv 6; _a6=$NFT_ALLOW
                _ms="${ID#enf_}"
                _new_in=$(printf '    ip saddr { %s } %s dport %s return comment "%s"\n    ip6 saddr { %s } %s dport %s return comment "%s"\n    %s dport %s meter k4_%s { ip saddr limit rate over %s/second burst %s packets } drop comment "%s"\n    %s dport %s meter k6_%s { ip6 saddr limit rate over %s/second burst %s packets } drop comment "%s"' \
                    "$_a4" "$PROTO" "$PORT" "$_cmt" "$_a6" "$PROTO" "$PORT" "$_cmt" \
                    "$PROTO" "$PORT" "$_ms" "$RATE" "$BURST" "$_cmt" \
                    "$PROTO" "$PORT" "$_ms" "$RATE" "$BURST" "$_cmt")
                _new_fwd=$(printf '    ip saddr { %s } %s dport %s return comment "%s"\n    ip6 saddr { %s } %s dport %s return comment "%s"\n    %s dport %s meter kf4_%s { ip saddr limit rate over %s/second burst %s packets } drop comment "%s"\n    %s dport %s meter kf6_%s { ip6 saddr limit rate over %s/second burst %s packets } drop comment "%s"' \
                    "$_a4" "$PROTO" "$PORT" "$_cmt" "$_a6" "$PROTO" "$PORT" "$_cmt" \
                    "$PROTO" "$PORT" "$_ms" "$RATE" "$BURST" "$_cmt" \
                    "$PROTO" "$PORT" "$_ms" "$RATE" "$BURST" "$_cmt")
                RULES=8
                ;;
        esac
    fi

    {
        printf 'table inet kyuu {}\nflush table inet kyuu\ntable inet kyuu {\n'
        [ -n "$_prev_sets" ] && printf '%s\n' "$_prev_sets"
        printf '  chain input {\n    type filter hook input priority -5; policy accept;\n'
        printf '    tcp dport { %s } ct state established,related accept comment "kyuu-ssh-preserve"\n' "$_ssh_ports"
        if [ -n "$SSH_IP" ]; then
            fam_of "$SSH_IP"
            _sf=ip; [ "$FAM" = 6 ] && _sf=ip6
            printf '    %s saddr %s tcp dport { %s } accept comment "kyuu-ssh-client"\n' "$_sf" "$SSH_IP" "$_ssh_ports"
        fi
        [ -n "$_prev_in" ] && printf '%s\n' "$_prev_in"
        [ -n "$_new_in" ] && printf '%s\n' "$_new_in"
        printf '  }\n  chain output {\n    type filter hook output priority -5; policy accept;\n'
        [ -n "$_prev_out" ] && printf '%s\n' "$_prev_out"
        [ -n "$_new_out" ] && printf '%s\n' "$_new_out"
        printf '  }\n  chain forward {\n    type filter hook forward priority -5; policy accept;\n'
        [ -n "$_prev_fwd" ] && printf '%s\n' "$_prev_fwd"
        [ -n "$_new_fwd" ] && printf '%s\n' "$_new_fwd"
        printf '  }\n}\n'
    } >"$NFT_TMP"
}

run_nftables_op() {
    case "$OP" in
        apply | renew)
            nft_render_table apply
            nft_commit_atomic "$NFT_TMP"
            ok "id=$ID" "backend=nftables" "rules=$RULES" "families=4,6" "expires=$EXPIRES"
            ;;
        rollback)
            nft_render_table rollback
            nft_commit_atomic "$NFT_TMP"
            ok "id=$ID" "backend=nftables" "rules=0" "families=4,6"
            ;;
        list)
            printf '%s\n' "$RECEIPT_HEADER" "op=list" "status=ok" "backend=nftables" "families=4,6"
            nft list table inet kyuu 2>/dev/null |
                awk 'match($0, /comment "kyuu-enf_[0-9a-f]+/) { s = substr($0, RSTART + 14, RLENGTH - 14); print s }' |
                sort | uniq -c | while read -r _cnt _id; do
                    valid_id "$_id" && printf 'active=%s:%s\n' "$_id" "$_cnt"
                done
            printf '%s\n' end
            exit 0
            ;;
        inspect)
            printf '%s\n' "$RECEIPT_HEADER" "op=inspect" "status=ok" "backend=nftables" "families=4,6"
            nft list table inet kyuu 2>/dev/null | awk '
                /^[[:space:]]*chain[[:space:]]+/ { ch = $2; next }
                match($0, /comment "kyuu-enf_[0-9a-f]+(\|[^"]*)?"/) {
                    c = substr($0, RSTART + 14, RLENGTH - 15)
                    split(c, parts, "|")
                    id = parts[1]
                    ex = parts[2]
                    body = substr($0, 1, RSTART - 1)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", body)
                    gsub(/[^A-Za-z0-9_.,:\/ +-]/, " ", body)
                    if (length(body) > 96) body = substr(body, 1, 96)
                    printf "rule=%s|%s|%s|%s\n", id, ch, body, ex
                }
            '
            printf '%s\n' end
            exit 0
            ;;
        off)
            nft delete table inet kyuu >/dev/null 2>&1 || true
            ok "backend=nftables" "families=4,6"
            ;;
    esac
}

# ---- operations ---------------------------------------------------------------------------------

if use_nftables; then
    run_nftables_op
fi

case "$OP" in
    apply | renew)
        detect_families
        if [ "$KIND" = block_source ] && ! has_word "$FAMS" "$S_FAM"; then
            fail family_unavailable
        fi
        for _f in $FAMS; do
            ensure_chains "$_f" || fail chain_setup
        done
        delete_id || fail delete_failed
        if ! add_rules; then
            delete_id
            fail iptables_failed
        fi
        csv "$FAMS"
        _fams=$CSV
        csv "$DOCKER"
        ok "id=$ID" "backend=iptables" "rules=$RULES" "families=$_fams" "docker_user=$CSV" "expires=$EXPIRES"
        ;;
    rollback)
        detect_families
        delete_id || fail delete_failed
        csv "$FAMS"
        ok "id=$ID" "backend=iptables" "rules=$DELETED" "families=$CSV"
        ;;
    list)
        detect_families
        _ids=''
        for _f in $FAMS; do
            bin_for "$_f"
            for _chain in $CHAINS; do
                _ids="$_ids $("$BIN" -w -n -L "$_chain" 2>/dev/null |
                    awk 'match($0, /\/\* kyuu-enf_[0-9a-f]+ \*\//) { print substr($0, RSTART + 8, RLENGTH - 11) }')"
            done
        done
        csv "$FAMS"
        printf '%s\n' "$RECEIPT_HEADER" "op=list" "status=ok" "backend=iptables" "families=$CSV"
        for _id in $_ids; do
            valid_id "$_id" && printf '%s\n' "$_id"
        done | sort | uniq -c | while read -r _cnt _id; do
            printf 'active=%s:%s\n' "$_id" "$_cnt"
        done
        printf '%s\n' end
        exit 0
        ;;
    inspect)
        detect_families
        csv "$FAMS"
        printf '%s\n' "$RECEIPT_HEADER" "op=inspect" "status=ok" "backend=iptables" "families=$CSV"
        for _f in $FAMS; do
            bin_for "$_f"
            for _chain in $CHAINS; do
                "$BIN" -w -n -L "$_chain" 2>/dev/null | awk -v ch="$_chain" '
                    match($0, /\/\* kyuu-enf_[0-9a-f]+ \*\//) {
                        id = substr($0, RSTART + 8, RLENGTH - 11)
                        ex = ""
                        if (match($0, /TIME to [0-9T:-]+/)) {
                            ex = substr($0, RSTART + 8, RLENGTH - 8) "Z"
                        }
                        summary = $1 " " $2 " " $4 " " $5
                        gsub(/[^A-Za-z0-9_.,:\/ +-]/, "", summary)
                        printf "rule=%s|%s|%s|%s\n", id, ch, summary, ex
                    }
                '
            done
        done
        printf '%s\n' end
        exit 0
        ;;
    off)
        _did_nft=0
        if [ -z "$BACKEND" ] && command -v nft >/dev/null 2>&1; then
            nft delete table inet kyuu >/dev/null 2>&1 || true
            _did_nft=1
        fi
        probe_families
        if [ -z "$FAMS" ]; then
            if [ "$_did_nft" = 1 ]; then
                ok "backend=nftables" "families=4,6"
            fi
            fail no_iptables
        fi
        _rc=0
        for _f in $FAMS; do
            bin_for "$_f"
            for _pair in INPUT:KYUU-IN OUTPUT:KYUU-OUT DOCKER-USER:KYUU-FWD; do
                _parent=${_pair%%:*} _chain=${_pair#*:}
                _i=0
                while [ "$_i" -lt 32 ] && "$BIN" -w -D "$_parent" -j "$_chain" >/dev/null 2>&1; do
                    _i=$((_i + 1))
                done
            done
            for _chain in $CHAINS; do
                if "$BIN" -w -n -L "$_chain" >/dev/null 2>&1; then
                    "$BIN" -w -F "$_chain" >&2 || _rc=1
                    "$BIN" -w -X "$_chain" >&2 || _rc=1
                fi
            done
        done
        [ "$_rc" = 0 ] || fail off_incomplete
        csv "$FAMS"
        ok "backend=iptables" "families=$CSV"
        ;;
esac
fail missing_op
