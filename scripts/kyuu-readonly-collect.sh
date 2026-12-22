#!/bin/sh
# KYUU v0.1 — Read-Only Host Fact Collector
# SPDX-License-Identifier: Apache-2.0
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

# >>> kyuu credential_files v1
# Credential file metadata. Keep this block identical in scripts/kyuu-readonly-collect.sh
# and internal/target/l1_ssh.go; internal/secrets/credfile mirrors it in Go. Only key
# names, owners, modes and truncated SHA-256 fingerprints computed on this host are
# printed. Symlinks below a home or base directory are never followed and reads are
# bounded by CRED_MAX bytes per file.
CRED_MAX=4194304
CRED_NF=0
CRED_ROOT_REAL=""
CRED_AWK_LIB='
BEGIN {
    NEX = split("id ids type uri url urls file path name names expiry expiresat expiresin expireson expires expiration scope scopes hint endpoint enabled count length region user username email version fingerprint kind mode prefix helper format command env var", EXS, " ")
    NIN = split("token secret passw apikey privatekey accesskey masterkey keydata credential passphrase authorization bearer cookie sessionkey", INS, " ")
    n = 0; stop = 0
}
function endsw(s, t) { return length(s) >= length(t) && substr(s, length(s) - length(t) + 1) == t }
function san(s) { gsub("[^A-Za-z0-9_.@/:-]+", "_", s); return s }
function sanc(s) { return substr(san(s), 1, 64) }
function jc(p, c) {
    if (c == "") return p
    if (substr(c, 1, 1) == "[") return p c
    if (p == "") return c
    return p "." c
}
function sens(k,   x, i) {
    x = tolower(k); gsub(/[^a-z0-9]/, "", x)
    if (x == "") return 0
    for (i = 1; i <= NEX; i++) if (endsw(x, EXS[i])) return 0
    for (i = 1; i <= NIN; i++) if (index(x, INS[i]) > 0) return 1
    return (length(x) > 3 && endsw(x, "key") && !endsw(x, "publickey"))
}
function cls(v,   lv, c1) {
    lv = tolower(substr(v, 1, 7))
    if (lv == "bearer ") { v = substr(v, 8); sub(/^[ \t]+/, "", v) }
    else { lv = substr(lv, 1, 6); if (lv == "basic " || lv == "token ") { v = substr(v, 7); sub(/^[ \t]+/, "", v) } }
    CV = v
    lv = tolower(v)
    if (v == "" || lv == "null" || lv == "none" || lv == "nil" || lv == "true" || lv == "false" || lv == "~" || lv == "undefined") return ""
    c1 = substr(v, 1, 1)
    if (c1 == "<" || substr(v, 1, 9) == "[REDACTED") return ""
    if (substr(v, 1, 2) == "${" || substr(v, 1, 2) == "{{" || substr(v, 1, 11) == "os.environ/" || c1 == "/" || substr(v, 1, 2) == "./" || substr(v, 1, 2) == "~/") return "ref"
    if (c1 == "$" && substr(v, 2, 1) ~ /^[A-Za-z_]$/) return "ref"
    if (length(v) < 6) return ""
    return "inline"
}
function vk(v) {
    if (v ~ "^[A-Za-z][A-Za-z0-9+.-]*://[^/@:]*:[^/@]+@") return "uri_pw"
    if (substr(v, 1, 10) == "-----BEGIN") return "pem"
    if (substr(v, 1, 3) == "sk-") return "sk"
    if (v ~ /^gh[pousr]_/ || substr(v, 1, 11) == "github_pat_") return "github"
    if (v ~ /^xox[abprs]-/) return "slack"
    if (length(v) == 20 && v ~ /^A[KS]IA[A-Z0-9]+$/) return "aws_akid"
    if (substr(v, 1, 4) == "AIza") return "google_api"
    if (substr(v, 1, 3) == "eyJ" && index(v, ".") > 0) return "jwt"
    return "other"
}
function cand(p, k, raw, ln,   st, v, t) {
    if (stop) return
    if (index(raw, "\n") > 0) return
    st = cls(raw); v = CV
    if (st == "") return
    if (!sens(k)) {
        if (st != "inline") return
        t = vk(v)
        if (t == "pem" || t == "sk" || t == "github" || t == "slack" || t == "aws_akid" || t == "google_api") { if (length(v) < 20) return }
        else if (t != "uri_pw") return
    }
    if (n >= MAXE) { stop = 1; return }
    n++
    if (st == "inline") { printf "K%d|inline|%s|%s\n", ln, vk(v), p; printf "V%s\n", v }
    else printf "R%d|ref|-|%s\n", ln, p
}
'
CRED_AWK_JSON='
BEGIN { RS = "\""; d = 0; ins = 0; tok = ""; pend = 0; ln = 1; snl = 0; ck = ""; tl = 1 }
function comp() { if (d > 0 && ft[d] == "a") return "[" fi[d] "]"; return ck }
function nkey(leaf,   k) {
    if (substr(leaf, 1, 1) != "[") return leaf
    for (k = d; k >= 1; k--) if (fn[k] != "" && substr(fn[k], 1, 1) != "[") return fn[k]
    return ""
}
function emitval(   leaf, p, k) {
    leaf = comp(); p = ""
    for (k = 1; k <= d; k++) p = jc(p, fn[k])
    p = substr(jc(p, leaf), 1, MAXK)
    cand(p, nkey(leaf), ptok, pl)
}
{
    r = $0
    if (ins) {
        snl += gsub(/\n/, "\n", r)
        nb = 0; i = length(r)
        while (i > 0 && substr(r, i, 1) == "\\") { nb++; i-- }
        if (nb % 2 == 1) { tok = tok r "\""; next }
        tok = tok r; ins = 0; ln += snl; snl = 0
        pend = 1; ptok = tok; pl = tl; tok = ""
        next
    }
    nl = gsub(/\n/, "\n", r)
    gsub(/[ \t\r\n0-9A-Za-z.+-]+/, "", r)
    m = length(r)
    for (i = 1; i <= m; i++) {
        c = substr(r, i, 1)
        if (index("{}[],:", c) == 0) continue
        if (pend) {
            pend = 0
            if (c == ":") { ck = sanc(ptok); continue }
            emitval()
            if (stop) exit
        }
        if (c == "{" || c == "[") {
            nm = ""; if (d > 0) nm = comp()
            d++; ft[d] = (c == "{") ? "o" : "a"; fn[d] = nm; fi[d] = 0; ck = ""
        } else if (c == "}" || c == "]") {
            if (d > 0) d--
        } else if (c == ",") {
            if (d > 0 && ft[d] == "a") fi[d]++
            else ck = ""
        }
    }
    ln += nl
    ins = 1; tl = ln; tok = ""; snl = 0
}
END { if (pend && !stop) emitval() }
'
CRED_AWK_KV='
BEGIN { sp = 0; sect = "" }
{
    line = $0; sub(/\r$/, "", line)
    t = line; sub(/^[ \t]+/, "", t)
    if (t == "") next
    c1 = substr(t, 1, 1)
    if (c1 == "#" || c1 == ";") next
    ind = length(line) - length(t)
    tt = t; sub(/[ \t]+$/, "", tt)
    if (c1 == "[" && length(tt) >= 2 && substr(tt, length(tt), 1) == "]") {
        sect = substr(tt, 2, length(tt) - 2); sub(/^[ \t]+/, "", sect); sub(/[ \t]+$/, "", sect)
        sect = sanc(sect); sp = 0; next
    }
    if (c1 == "-") {
        c2 = substr(t, 2, 1)
        if (c2 == "" || c2 == " " || c2 == "\t") {
            r = substr(t, 2); r2 = r; sub(/^[ \t]+/, "", r2)
            ind = ind + 1 + length(r) - length(r2); t = r2
            if (t == "") next
        }
    }
    pe = index(t, "="); pc = 0; s = t; off = 0
    while ((j = index(s, ":")) > 0) {
        x = substr(s, j + 1, 1)
        if (x == "" || x == " " || x == "\t") { pc = off + j; break }
        s = substr(s, j + 1); off += j
    }
    if (pc > 0 && (pe == 0 || pc < pe)) sep = pc
    else if (pe > 0) sep = pe
    else next
    k = substr(t, 1, sep - 1); v = substr(t, sep + 1)
    sub(/^[ \t]+/, "", k); sub(/[ \t]+$/, "", k); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
    q = substr(k, 1, 1)
    if (length(k) >= 2 && (q == "\"" || q == SQ) && substr(k, length(k), 1) == q) k = substr(k, 2, length(k) - 2)
    if (k == "") next
    k = sanc(k)
    while (sp > 0 && sind[sp] >= ind) sp--
    if (v == "" || v ~ /^[|>][-+0-9]*$/) { sp++; skey[sp] = k; sind[sp] = ind; next }
    q = substr(v, 1, 1)
    if (q == "\"" || q == SQ) { r = substr(v, 2); j = index(r, q); if (j > 0) v = substr(r, 1, j - 1); else v = r }
    else {
        j = index(v, " #"); if (j > 0) v = substr(v, 1, j - 1)
        j = index(v, "\t#"); if (j > 0) v = substr(v, 1, j - 1)
        sub(/[ \t]+$/, "", v)
    }
    p = sect
    for (i = 1; i <= sp; i++) p = jc(p, skey[i])
    p = substr(jc(p, k), 1, MAXK)
    cand(p, k, v, NR)
    if (stop) exit
}
'
CRED_AWK_GIT='
{
    line = $0; sub(/\r$/, "", line); sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    j = index(line, "://"); if (j <= 1) next
    sc = substr(line, 1, j - 1); rest = substr(line, j + 3)
    hp = rest; k = index(rest, "/"); if (k > 0) hp = substr(rest, 1, k - 1)
    at = 0; s = hp; off = 0
    while ((m = index(s, "@")) > 0) { at = off + m; s = substr(s, m + 1); off += m }
    if (at == 0) next
    ui = substr(hp, 1, at - 1); host = substr(hp, at + 1)
    c = index(ui, ":"); if (c == 0) next
    pw = substr(ui, c + 1); if (pw == "") next
    if (n >= MAXE) exit
    n++
    printf "K%d|inline|%s|%s\n", NR, vk(pw), substr(san(sc "://" host), 1, MAXK)
    printf "V%s\n", pw
}
'
CRED_AWK_PEM='
f == 0 && /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ { f = 1; bl = NR; enc = ($0 ~ /ENCRYPTED/); oss = ($0 ~ /OPENSSH/); next }
f == 1 {
    l = $0; sub(/\r$/, "", l)
    if (l ~ /^Proc-Type:/ && l ~ /ENCRYPTED/) enc = 1
    if (oss && substr(l, 1, 19) == "b3BlbnNzaC1rZXktdjE" && substr(l, 1, 40) != "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u") enc = 1
    f = 2; exit
}
END { if (f > 0) printf "P%d|%s\n", bl, (enc ? "encrypted" : "inline") }
'

cred_stat() {
    # $1 path, $2 optional "-L" to follow a symlink (base directories only)
    _st_o=$(stat ${2:-} -c '%a|%u|%g|%s|%Y' "$1" 2>/dev/null) || _st_o=$(stat ${2:-} -f '%Lp|%u|%g|%z|%m' "$1" 2>/dev/null) || return 1
    printf '%s\n' "$_st_o"
}

cred_nolink() {
    # $1 real base, $2 path below it: fails if any component below the base is a symlink.
    _nl_p="$1"; _nl_r="$2"
    while [ -n "$_nl_r" ]; do
        case "$_nl_r" in
            */*) _nl_c="${_nl_r%%/*}"; _nl_r="${_nl_r#*/}" ;;
            *) _nl_c="$_nl_r"; _nl_r="" ;;
        esac
        _nl_p="$_nl_p/$_nl_c"
        if [ -L "$_nl_p" ]; then return 1; fi
    done
    return 0
}

cred_inroot() {
    # $1 directory: under a fixture root it must be enterable and resolve inside the root.
    if [ -z "$CRED_ROOT_REAL" ]; then return 0; fi
    _ir_p=$(CDPATH= cd -P "$1" 2>/dev/null && pwd -P) || return 1
    case "$_ir_p" in "$CRED_ROOT_REAL"|"$CRED_ROOT_REAL"/*) return 0 ;; esac
    return 1
}

cred_dirs() {
    # $1 real base, $2 display base, $3 file path below the base.
    _dr_r="$1"; _dr_d="$2"; _dr_rel="$3"
    if _dr_m=$(cred_stat "$_dr_r" -L); then printf 'dir|%s|%s\n' "$_dr_d" "$_dr_m"; fi
    while :; do
        case "$_dr_rel" in */*) ;; *) break ;; esac
        _dr_c="${_dr_rel%%/*}"; _dr_rel="${_dr_rel#*/}"
        _dr_r="$_dr_r/$_dr_c"; _dr_d="$_dr_d/$_dr_c"
        if _dr_m=$(cred_stat "$_dr_r"); then printf 'dir|%s|%s\n' "$_dr_d" "$_dr_m"; fi
    done
    return 0
}

cred_entries() {
    # Reads K/V/R records from the awk analyzers and prints entry lines; values are hashed here and dropped.
    _en_k=""
    while IFS= read -r _en_r; do
        case "$_en_r" in
            K*) _en_k="${_en_r#K}" ;;
            V*)
                if [ -n "$_en_k" ]; then
                    _en_h=$(printf '%s' "${_en_r#V}" | sha256_stdin | cut -c1-16)
                    printf 'entry|%s|%s|sha256:%s\n' "$1" "$_en_k" "$_en_h"
                fi
                _en_k="" ;;
            R*) printf 'entry|%s|%s|-\n' "$1" "${_en_r#R}" ;;
        esac
    done
    return 0
}

cred_file() {
    # $1 real path, $2 display path, $3 class, $4 parse mode, $5 home user, $6 real base, $7 display base
    if [ "$CRED_NF" -ge 256 ]; then return 0; fi
    case "$2" in *'|'*|*[![:print:]]*) return 0 ;; esac
    if [ ! -f "$1" ] || [ -L "$1" ] || [ ! -r "$1" ]; then return 0; fi
    if ! cred_inroot "$6" || ! cred_nolink "$6" "${1#"$6"/}"; then return 0; fi
    _cf_m=$(cred_stat "$1") || return 0
    CRED_NF=$((CRED_NF + 1))
    cred_dirs "$6" "$7" "${2#"$7"/}"
    printf 'file|%s|%s|%s|%s\n' "$2" "$3" "$5" "$_cf_m"
    _cf_s="${_cf_m#*|*|*|}"; _cf_s="${_cf_s%%|*}"
    case "$_cf_s" in ''|*[!0-9]*) _cf_s=0 ;; esac
    if [ "$_cf_s" -gt "$CRED_MAX" ]; then printf 'trunc|%s\n' "$2"; fi
    case "$4" in
        json) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 "$CRED_AWK_LIB$CRED_AWK_JSON" 2>/dev/null | cred_entries "$2" ;;
        kv) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 -v SQ="'" "$CRED_AWK_LIB$CRED_AWK_KV" 2>/dev/null | cred_entries "$2" ;;
        gitcred) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 "$CRED_AWK_LIB$CRED_AWK_GIT" 2>/dev/null | cred_entries "$2" ;;
        pem)
            _cf_p=$(head -c "$CRED_MAX" "$1" 2>/dev/null | awk "$CRED_AWK_PEM" 2>/dev/null) || _cf_p=""
            case "$_cf_p" in
                P*'|'*)
                    _cf_p="${_cf_p#P}"
                    _cf_h=$(head -c "$CRED_MAX" "$1" 2>/dev/null | sha256_stdin | cut -c1-16)
                    printf 'entry|%s|%s|%s|pem|private_key|sha256:%s\n' "$2" "${_cf_p%%|*}" "${_cf_p#*|}" "$_cf_h" ;;
            esac ;;
    esac
    printf 'end|%s\n' "$2"
}

cred_try() {
    # $1 real home, $2 display home, $3 user, $4 class, $5 parse mode, $6 path below the home
    cred_file "$1/$6" "$2/$6" "$4" "$5" "$3" "$1" "$2"
}

cred_gateway() {
    # $1 real dir, $2 display dir, $3 home user, $4 real base, $5 display base
    if [ ! -d "$1" ] || ! cred_inroot "$1"; then return 0; fi
    for _gw_n in config.yaml config.yml litellm_config.yaml litellm-config.yaml proxy_config.yaml proxy_server_config.yaml; do
        _gw_f="$1/$_gw_n"
        if [ -f "$_gw_f" ] && [ ! -L "$_gw_f" ] && [ -r "$_gw_f" ]; then
            if head -c "$CRED_MAX" "$_gw_f" 2>/dev/null | awk '/^(model_list|litellm_settings|general_settings|router_settings):/ { g = 1; exit } END { exit (g ? 0 : 1) }' 2>/dev/null; then
                cred_file "$_gw_f" "$2/$_gw_n" llm_gateway_config kv "$3" "$4" "$5"
            fi
        fi
    done
    return 0
}

cred_home() {
    # $1 root prefix, $2 home (display), $3 user
    _hm_r="$1$2"; _hm_d="$2"
    cred_try "$_hm_r" "$_hm_d" "$3" claude_code json .claude/.credentials.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude/settings.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude/settings.local.json
    cred_try "$_hm_r" "$_hm_d" "$3" codex_cli json .codex/auth.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .cursor/mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .vscode/mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .config/Claude/claude_desktop_config.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .codeium/windsurf/mcp_config.json
    cred_try "$_hm_r" "$_hm_d" "$3" gcloud_adc json .config/gcloud/application_default_credentials.json
    cred_try "$_hm_r" "$_hm_d" "$3" aws_cli kv .aws/credentials
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli kv .azure/credentials
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/accessTokens.json
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/msal_token_cache.json
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/service_principal_entries.json
    cred_try "$_hm_r" "$_hm_d" "$3" oci_cli kv .oci/config
    cred_try "$_hm_r" "$_hm_d" "$3" kubeconfig kv .kube/config
    cred_try "$_hm_r" "$_hm_d" "$3" git_credentials gitcred .git-credentials
    cred_try "$_hm_r" "$_hm_d" "$3" git_credentials gitcred .config/git/credentials
    for _hm_f in "$_hm_r"/.oci/*.pem; do
        cred_file "$_hm_f" "$_hm_d${_hm_f#"$_hm_r"}" oci_api_key pem "$3" "$_hm_r" "$_hm_d"
    done
    for _hm_f in "$_hm_r"/.ssh/id_*; do
        case "$_hm_f" in *.pub) continue ;; esac
        cred_file "$_hm_f" "$_hm_d${_hm_f#"$_hm_r"}" ssh_private_key pem "$3" "$_hm_r" "$_hm_d"
    done
    for _hm_g in "" /litellm /.litellm; do
        cred_gateway "$_hm_r$_hm_g" "$_hm_d$_hm_g" "$3" "$_hm_r" "$_hm_d"
    done
    return 0
}

cred_system() {
    # $1 root prefix
    cred_file "$1/etc/rancher/k3s/k3s.yaml" /etc/rancher/k3s/k3s.yaml kubeconfig kv - "$1/etc/rancher/k3s" /etc/rancher/k3s
    cred_file "$1/etc/kubernetes/admin.conf" /etc/kubernetes/admin.conf kubeconfig kv - "$1/etc/kubernetes" /etc/kubernetes
    cred_gateway "$1/etc/litellm" /etc/litellm - "$1/etc/litellm" /etc/litellm
    cred_gateway "$1/app" /app - "$1/app" /app
    for _sy_d in "$1"/opt/* "$1"/srv/* "$1"/data/coolify/applications/*; do
        if [ ! -d "$_sy_d" ] || [ -L "$_sy_d" ]; then continue; fi
        _sy_p="${_sy_d#"$1"}"
        case "$_sy_p" in *'|'*|*[![:print:]]*) continue ;; esac
        cred_gateway "$_sy_d" "$_sy_p" - "$_sy_d" "$_sy_p"
    done
    return 0
}

emit_credential_files() {
    # $1 root prefix ("" on a live host), $2 passwd file, $3 scan mode
    printf 'scan|%s\n' "$3"
    CRED_NF=0
    CRED_ROOT_REAL=""
    if [ -n "$1" ]; then
        CRED_ROOT_REAL=$(CDPATH= cd -P "$1" 2>/dev/null && pwd -P) || CRED_ROOT_REAL="$1"
        if [ "$CRED_ROOT_REAL" = "/" ]; then CRED_ROOT_REAL=""; fi
    fi
    _ec_seen="|"
    _ec_n=0
    if [ -r "$2" ]; then
        while IFS=: read -r _ec_u _ec_x _ec_i _ec_g _ec_c _ec_h _ec_s || [ -n "$_ec_u" ]; do
            case "$_ec_h" in
                ""|/|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) continue ;;
                /*) ;;
                *) continue ;;
            esac
            case "$_ec_h" in *'|'*|*[![:print:]]*) continue ;; esac
            _ec_h="${_ec_h%/}"
            case "$_ec_h" in ""|/) continue ;; esac
            case "$_ec_seen" in *"|$_ec_h|"*) continue ;; esac
            _ec_seen="$_ec_seen$_ec_h|"
            if [ ! -d "$1$_ec_h" ] || ! cred_inroot "$1$_ec_h"; then continue; fi
            _ec_n=$((_ec_n + 1))
            if [ "$_ec_n" -gt 256 ]; then break; fi
            case "$_ec_u" in *'|'*|*[![:print:]]*) _ec_u="-" ;; esac
            cred_home "$1" "$_ec_h" "$_ec_u"
        done < "$2"
    fi
    cred_system "$1"
    return 0
}
# <<< kyuu credential_files v1

# Privileged read-only helper mode invoked strictly via /etc/sudoers.d/kyuu-ro
# with zero user-controlled parameters.
if [ "$MODE" = "protected" ]; then
    echo "===KYUU_PROTECTED_CREDENTIAL_FILES==="
    emit_credential_files "" "/etc/passwd" protected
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
    netstat -tulnpW 2>/dev/null || netstat -tulnp 2>/dev/null || netstat -an 2>/dev/null || true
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

# Credential files (AI tools, cloud CLIs, kubeconfig, git, SSH keys, LLM gateway configs):
# metadata, key names and truncated SHA-256 fingerprints only. Privileged mode reads every
# home through the sudo-allowed --read-protected call; otherwise only readable files.
echo "===KYUU_SECTION:credential_files==="
if [ -n "$PROTECTED_OUT" ] && printf '%s\n' "$PROTECTED_OUT" | grep -q '^===KYUU_PROTECTED_CREDENTIAL_FILES===$'; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_CREDENTIAL_FILES===$/ { flag=1; next }
        /^===KYUU_PROTECTED_SUDOERS===$/ { flag=0 }
        flag { print }
    '
elif [ -n "$ROOT_PREFIX" ]; then
    emit_credential_files "$ROOT_PREFIX" "${ETC_DIR}/passwd" fixture
else
    CRED_SCAN_MODE="user"
    if [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; then
        CRED_SCAN_MODE="root"
    fi
    emit_credential_files "" "/etc/passwd" "$CRED_SCAN_MODE"
fi

echo "===KYUU_END==="
