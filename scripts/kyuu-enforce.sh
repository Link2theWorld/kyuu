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

PROTECTED="127.0.0.0/8 0.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 ::1/128 ::/128 fe80::/10 ff00::/8"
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
                apply | rollback | renew | list | off) OP=$val ;;
                *) fail invalid_op ;;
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
                restrict_service_port | block_oob_egress | block_source) KIND=$val ;;
                *) fail invalid_kind ;;
            esac
            ;;
        proto)
            once proto
            [ "$val" = tcp ] || fail invalid_proto
            PROTO=$val
            ;;
        port)
            once port
            valid_port "$val" || fail invalid_port
            PORT=$val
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
    list | off)
        [ -z "$ID$KIND$PROTO$PORT$SRC$EXPIRES$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    rollback)
        [ -n "$ID" ] || fail missing_id
        [ -z "$KIND$PROTO$PORT$SRC$EXPIRES$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
        ;;
    apply | renew)
        [ -n "$ID" ] || fail missing_id
        [ -n "$EXPIRES" ] || fail missing_expires
        case "$KIND" in
            restrict_service_port)
                [ -n "$PROTO" ] && [ -n "$PORT" ] || fail missing_port
                [ -z "$SRC$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_source)
                [ -n "$SRC" ] || fail missing_src
                [ -z "$PROTO$PORT$ALLOWS$DOMAINS$SUFFIXES$EXCEPTS" ] || fail unexpected_field
                ;;
            block_oob_egress)
                [ -n "$DOMAINS$SUFFIXES" ] || fail missing_domain
                [ -z "$PROTO$PORT$ALLOWS$SRC" ] || fail unexpected_field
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
        restrict_service_port)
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
detect_families() {
    for _f in 4 6; do
        bin_for "$_f"
        if command -v "$BIN" >/dev/null 2>&1 && "$BIN" -w -n -L INPUT >/dev/null 2>&1; then
            FAMS="$FAMS $_f"
        fi
    done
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

# ---- operations ---------------------------------------------------------------------------------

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
        ok "id=$ID" "rules=$RULES" "families=$_fams" "docker_user=$CSV" "expires=$EXPIRES"
        ;;
    rollback)
        detect_families
        delete_id || fail delete_failed
        csv "$FAMS"
        ok "id=$ID" "rules=$DELETED" "families=$CSV"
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
        printf '%s\n' "$RECEIPT_HEADER" "op=list" "status=ok" "families=$CSV"
        for _id in $_ids; do
            valid_id "$_id" && printf '%s\n' "$_id"
        done | sort | uniq -c | while read -r _cnt _id; do
            printf 'active=%s:%s\n' "$_id" "$_cnt"
        done
        printf '%s\n' end
        exit 0
        ;;
    off)
        detect_families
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
        ok "families=$CSV"
        ;;
esac
fail missing_op
