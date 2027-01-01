#!/bin/sh
# KYUU v0.1 — Read-Only Host Fact Collector
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0
#
# Security contract:
#   - Strictly read-only: performs zero filesystem writes, zero service mutations,
#     zero outbound network connections, and zero active probing (No Hack-Back).
#   - Takes one thing from SSH_ORIGINAL_COMMAND when invoked via SSH forced command: "kyuu-look LOOK [ARGUMENT]",
#     which goes to kyuu-look.sh. That has a fixed list of looks and checks its argument. Everything else is ignored.
#   - Never emits a value that can be a password or a key: of the files it reads, only names,
#     places and the settings that decide who can reach what are printed.
#   - Looks for keys in a .env or Compose file only when every account of the host may read it,
#     or when a git repository that has a copy elsewhere holds the same version.

set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

# Output format. Version 2 adds the services, network, sshd, containers and accounts sections and "unread|what|reason"
# lines for everything that could not be read. Version 3 adds the loaded and updates sections.
COLLECTOR_VERSION=3

# A single look, asked for over the SSH forced command. The words are plain, so splitting them runs nothing.
case "${SSH_ORIGINAL_COMMAND:-}" in
    "kyuu-look "*)
        LOOK_WORDS="${SSH_ORIGINAL_COMMAND#kyuu-look }"
        unset SSH_ORIGINAL_COMMAND
        case "$LOOK_WORDS" in
            *[!A-Za-z0-9_./@:+\ -]*)
                echo "error: unsupported character in the look" >&2
                exit 2
                ;;
        esac
        if [ ! -x /usr/local/bin/kyuu-look.sh ]; then
            echo "===KYUU_LOOK_MISSING==="
            exit 3
        fi
        set -f
        # shellcheck disable=SC2086 # one word for each argument
        set -- $LOOK_WORDS
        exec /usr/local/bin/kyuu-look.sh "$@"
        ;;
esac

# When invoked over SSH forced command, ignore any other client-supplied arguments or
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
            --live)
                # Sections of the running system only, for a control plane that reads the files itself.
                MODE="live"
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
                echo "Usage: kyuu-readonly-collect.sh [--read-protected | --live] [--fixture-root DIR]"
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

# unread WHAT WHY: names a part of the host that was not read. echo would take a backslash in a name for the beginning of
# another character, such as the end of the line.
unread() { printf 'unread|%s|%s\n' "$1" "$2"; }

# word NAME: a name in one word. Every user of the host names his own programs and directories.
word() {
    printf '%s' "$1" | tr '\001-\040\177' '_'
}

# without_values FILE: passwd or group without the digest of a password, which old systems keep in the second field, and
# without what somebody wrote about an account.
without_values() {
    awk -F: -v OFS=: '$2 !~ /^[x*!]*$/ { $2 = "set" } NF >= 7 { $5 = "" } { print }' "$1"
}

# AWK_SUDO: sudo_rule(TEXT) returns what a rule of sudo has behind the "=". An argument can be a password: only names of
# options are kept, and the arguments of programs that start services. sudoCommand in internal/collectors does the same.
AWK_SUDO='
function sudo_rule(text,   n, w, i, word, end, cmd, arg, service, out) {
    if (match(text, /[^(,:%\\ \t]#/)) text = substr(text, 1, RSTART)
    gsub(/\\,/, "_", text); gsub(/,/, ", ", text); gsub(/\)/, ") ", text)
    while (match(text, /\([^()]*[ \t][^()]*\)/)) { # The accounts it runs as are one word.
        word = substr(text, RSTART, RLENGTH); gsub(/[ \t]+/, "", word)
        text = substr(text, 1, RSTART - 1) word substr(text, RSTART + RLENGTH)
    }
    n = split(text, w, /[ \t]+/); cmd = 0; out = ""
    for (i = 1; i <= n; i++) {
        word = w[i]; end = sub(/,$/, "", word)
        if (word ~ /^#/) break
        if (word == "" && !end) continue
        if (cmd) {
            if (match(word, /^--[a-z][a-z-]*/)) word = substr(word, 1, RLENGTH)
            else if (word != "*" && word != "\"\"" && !(service && word ~ /^[A-Za-z0-9_.@*-]+$/)) word = "..."
            if (word != "..." || arg != word) out = out " " word
            arg = word
        } else if (word ~ /^([A-Z_]+:)*!*([\/~^][^ ]*|[A-Z][A-Z0-9_]*|sudoedit)$/) {
            out = out " " word; cmd = 1; arg = ""; service = word ~ /\/(systemctl|service|journalctl)$/
        } else if (word ~ /^\([^()]*\)$|^([A-Z_]+:)+$/) out = out " " word
        if (end) { out = out ","; cmd = 0 }
    }
    return out
}
'

# sudoers_rules FILE: who may run which programs.
sudoers_rules() {
    awk "$AWK_SUDO"'
        line == "" && /^[ \t]*#[^0-9]/ { next }
        { line = line $0 }
        sub(/\\$/, " ", line) { next }
        { $0 = line; line = ""; eq = index($0, "=") }
        # KYUU does not use settings and aliases. A "#" with a number in front of the "=" can be the ID of an account.
        /^[ \t]*#|^[^=]*#[^0-9]/ || $1 ~ /^(@include|Defaults|(User|Runas|Host|Cmnd)_Alias$)/ { next }
        eq { print substr($0, 1, eq) sudo_rule(substr($0, eq + 1)) }' "$1"
}

# login_keys FILE: the keys of an authorized_keys file, with the program that a key is limited to and without its
# arguments and variables. Nothing else in the file is printed: some people keep a password there. Behind a key, only
# what looks like a name is: that of an account and a computer, one word, or words of letters.
login_keys() {
    awk "$AWK_RANDOM"'
        function owner(text) {
            if (text ~ /^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+([ \t]|$)/) { sub(/[ \t].*/, "", text); return text }
            if (text ~ /^[A-Za-z0-9._+-]+$/) return length(text) > 64 || random(text) ? "" : text
            if (text !~ /[!-~]/) return text
            return text ~ /[^A-Za-z \047-]/ || tolower(text) ~ /(^|[ -])(pw|pwd|pass|passw[a-z]*|passphrase|pin|secret|token|login)([ -]|$)/ ? "" : text
        }
        # What images for the cloud put before the key on root. It opens nothing, which only the whole command shows.
        BEGIN { REFUSAL = "^echo \047Please login as the user \\\\\"[A-Za-z0-9._-]+\\\\\" rather than the user \\\\\"[A-Za-z0-9._-]+\\\\\"[.]?\047; *echo; *sleep [0-9]+(; *exit [0-9]+)?\"[, \t]+$" }
        BEGIN { KEY = "^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\\.com)[ \t]+AAAA[A-Za-z0-9+/]+=*([ \t]|$)" }
        {
            line = $0; sub(/^[ \t]+/, "", line); out = ""
            while (line !~ KEY && match(line, /^[A-Za-z0-9-]+(="([^"\\]|\\.)*")?[, \t]+/)) {
                option = substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1); end = substr(option, length(option))
                name = tolower(option); sub(/[=, \t].*/, "", name)
                if (name ~ /^(command|environment)$/) {
                    sub(/^[^"]*"/, "", option)
                    if (name == "command" && option ~ REFUSAL) option = name "=\"" option
                    else option = name "=\"" (name == "command" && match(option, /^[A-Za-z0-9_.\/~-]+[" \t]/) ? substr(option, 1, RLENGTH - 1) : "...") "\"" end
                } else if ((option ~ /=/ && name !~ /^(from|expiry-time|permitopen|permitlisten|principals|tunnel)$/) ||
                    (option !~ /=/ && name !~ /^((no-)?(agent-forwarding|port-forwarding|pty|touch-required|user-rc|x11-forwarding)|cert-authority|restrict|verify-required)$/)) option = "unknown" end
                out = out option
            }
            if (line !~ KEY) next
            match(line, /^[^ \t]+[ \t]+[^ \t]+[ \t]*/)
            text = substr(line, RLENGTH + 1); sub(/[ \t\r]+$/, "", text)
            print out substr(line, 1, RLENGTH) owner(text)
        }' "$1"
}

emit_sudoers_files() {
    base_etc="$1"
    if [ -r "${base_etc}/sudoers" ]; then
        echo "[/etc/sudoers]"
        sudoers_rules "${base_etc}/sudoers"
    elif [ -e "${base_etc}/sudoers" ]; then
        echo "unread|/etc/sudoers|permission denied"
    fi
    if [ -d "${base_etc}/sudoers.d" ]; then
        for f in "${base_etc}/sudoers.d"/*; do
            [ -f "$f" ] || continue
            [ -r "$f" ] || continue
            # sudo ignores the other names too.
            case "$(basename "$f")" in
                *.*|*~|README) continue ;;
            esac
            echo "[/etc/sudoers.d/$(basename "$f")]"
            sudoers_rules "$f"
        done
    fi
}

# key_files: where sshd looks for the keys of an account, as its setting AuthorizedKeysFile.
key_files() {
    kf_set=$(sshd -T 2>/dev/null </dev/null | awk 'tolower($1) == "authorizedkeysfile" { $1 = ""; print }' || true)
    printf '%s\n' "${kf_set:-.ssh/authorized_keys .ssh/authorized_keys2}"
}

# locked FILE: which of the attributes i (immutable) and a (append only) keep a file or directory as it is.
locked() {
    lsattr -d "$1" 2>/dev/null </dev/null | awk '{ gsub(/[^ia]/, "", $1); print $1 }' || true
}

# emit_authorized_keys PASSWD PREFIX KEY_FILES: the keys that log in to each account, with their file.
emit_authorized_keys() {
    [ -r "$1" ] || return 0
    awk -F: -v files="$3" '
        BEGIN { n = split(files, file, " ") }
        $1 == "" || $6 == "" { next }
        {
            for (i = 1; i <= n; i++) {
                path = file[i]
                if (path == "none") continue
                # One file for all accounts says nothing about those that nobody logs in to.
                if (path ~ /^\// && path !~ /%[uUh]/ && $7 ~ /\/(nologin|false|sync|halt|shutdown)$/) continue
                gsub(/%h/, $6, path); gsub(/%u/, $1, path); gsub(/%U/, $3, path)
                if (path !~ /^\//) path = $6 "/" path
                print $1, path
            }
        }' "$1" | while read -r ak_user ak_path; do
        answers "$2" "$ak_path" || continue
        ak_file="$2$ak_path"
        [ -f "$ak_file" ] && [ -r "$ak_file" ] || continue
        echo "[user=${ak_user} path=${ak_path} attr=$(locked "$ak_file") dir_attr=$(locked "$(dirname "$ak_file")")]"
        login_keys "$ak_file"
    done
}

# >>> kyuu credential_files v1
# Credential file metadata; internal/secrets/credfile mirrors this block in Go. Only key
# names, owners, modes and truncated SHA-256 fingerprints computed on this host are
# printed. Symlinks below a home or base directory are never followed and reads are
# bounded by CRED_MAX bytes per file.
CRED_MAX=4194304
CRED_NF=0
CRED_ROOT_REAL=""
# A word of 20 letters and digits or more is a key, not a name. An address without its keys leads to the same directory.
AWK_RANDOM='
function random(s,   i, m, part) {
    m = split(s, part, /[^A-Za-z0-9]+/)
    for (i = 1; i <= m; i++) if (length(part[i]) >= 20 && part[i] ~ /[0-9][A-Za-z]|[A-Za-z][0-9]/) return 1
    return 0
}
function address(s,   part, out) {
    if (!random(s)) return s
    while (match(s, /[A-Za-z0-9]+/)) {
        part = substr(s, RSTART, RLENGTH)
        out = out substr(s, 1, RSTART - 1) (random(part) ? "_" : part)
        s = substr(s, RSTART + RLENGTH)
    }
    return out s
}
'
CRED_AWK_LIB="$AWK_RANDOM"'
BEGIN {
    NEX = split("id ids type uri url urls file path name names expiry expiresat expiresin expireson expires expiration scope scopes hint endpoint enabled count length region user username email version fingerprint kind mode prefix helper format command env var age ttl lifetime seconds minutes hours days limit timeout interval duration secure httponly samesite domain issuer audience algorithm header provider tokenizer users", EXS, " ")
    NIN = split("token secret passw apikey privatekey accesskey masterkey keydata credential passphrase authorization bearer cookie sessionkey", INS, " ")
    n = 0; stop = 0
}
function endsw(s, t) { return length(s) >= length(t) && substr(s, length(s) - length(t) + 1) == t }
function san(s) { gsub("[^A-Za-z0-9_.@/:-]+", "_", s); return s }
# A name can be a key itself, or an address with a password.
function hidden(s) { return vk(s) != "other" || s ~ /[?=]|:\/\/.*@/ || random(s) }
function sanc(s) { return hidden(s) ? "_" : substr(san(s), 1, 64) }
# What stands before "=" or ":" is a name, or a command or an address that ends with one: the rest can hold passwords.
function lastname(k, v,   w, c) {
    if (k !~ /[^A-Za-z0-9_.-]/) return k
    if (index(k, "://") && index(v, "@") || !match(k, /[A-Za-z0-9_.-]+$/)) return ""
    w = substr(k, RSTART); c = substr(k, RSTART - 1, 1)
    return index("\"\047`?&;,{([", c) || c ~ /[ \t]/ && (w ~ /^-/ || k ~ /(^|[ \t;&(\047"])(export|env|set)[ \t]+[^ \t]*$/) ? w : ""
}
function jc(p, c) {
    if (c == "") return p
    if (substr(c, 1, 1) == "[") return p c
    if (p == "") return c
    return p "." c
}
function norm(k) { k = tolower(k); gsub(/[^a-z0-9]/, "", k); return k }
function sens(k,   x, i) {
    x = norm(k)
    if (x == "") return 0
    for (i = 1; i <= NEX; i++) if (endsw(x, EXS[i])) return 0
    for (i = 1; i <= NIN; i++) if (index(x, INS[i]) > 0) return 1
    return (length(x) > 3 && endsw(x, "key") && !endsw(x, "publickey"))
}
function passname(k,   x) {
    x = norm(k)
    return endsw(x, "password") || endsw(x, "passwd") || endsw(x, "pass") || endsw(x, "pwd")
}
# The default of a variable is a value that stands in the file. own has the variables that have another one.
function unwrap(v,   k, d) {
    while (v ~ /^[$][{][A-Za-z_][A-Za-z0-9_]*:?-([^{}]+|[$][{][^{}]*[}])[}]$/) {
        k = substr(v, 3); sub(/:?-.*/, "", k)
        d = substr(v, index(v, "-") + 1); d = substr(d, 1, length(d) - 1)
        if ((k in own) && own[k] != d) return "${" k "}"
        v = d
    }
    return v
}
function nothing(v) {
    return v == "" || tolower(v) ~ /^(null|none|nil|true|false|~|undefined)$/ || substr(v, 1, 1) == "<" || substr(v, 1, 9) == "[REDACTED" || v ~ /^([*]|\342\200\242)+$/
}
# What says where the value is. Passwords begin with "/" and "$", too.
function refers(v,   two) {
    two = substr(v, 1, 2)
    if (two == "${" || two == "$(" || two == "{{" || two == "./" || two == "~/" || substr(v, 1, 11) == "os.environ/") return 1
    if (two ~ /^[$][A-Za-z_]$/) return APP == "compose_file" || v ~ /^[$][A-Za-z_]+$/ || v ~ /^[$][A-Z_][A-Z0-9_]*([^A-Za-z0-9_]|$)/
    if (substr(v, 1, 1) != "/" || random(v)) return 0
    return v ~ /^\/[a-z_-]*([.][a-z0-9.]+)?\/?$/ || v ~ /^\/[^\/]+\/./ && v ~ /^[A-Za-z0-9._@:,(){} $~\/-]+$/
}
function cls(v,   lv, d) {
    lv = tolower(substr(v, 1, 7))
    if (lv == "bearer ") { v = substr(v, 8); sub(/^[ \t]+/, "", v) }
    else { lv = substr(lv, 1, 6); if (lv == "basic " || lv == "token ") { v = substr(v, 7); sub(/^[ \t]+/, "", v) } }
    CV = d = unwrap(v)
    if (refers(d)) return "ref"
    if (nothing(d) || !short && length(d) < 6) return d == v ? "" : "ref"
    return "inline"
}
# The password in an address, or in the words that open the connection to a database.
function within(v,   s) {
    if (match(v, "^[A-Za-z][A-Za-z0-9+.-]*://([$][{][^}]*[}]|[$][^/@:{]|[^/@:$])*:")) {
        s = substr(v, RLENGTH + 1)
        if (match(s, "^([$][{][^}]*[}]|[$][^/@{]|[^/@$])+@")) return substr(s, 1, RLENGTH - 1)
    }
    if (!match(tolower(v), /(^|[?&; \t])(password|passwd|pwd)=[^?&; \t]+/)) return ""
    s = substr(v, RSTART, RLENGTH)
    return substr(s, index(s, "=") + 1)
}
function vk(v,   s) {
    s = unwrap(within(v))
    if (!nothing(s) && !refers(s)) return "uri_pw"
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
    short = APP && passname(k)
    st = cls(raw); v = CV
    if (st == "" || st == "inline" && v ~ /^[0-9]+$/ && index(norm(k), "tokens")) return
    if (APP && tolower(v) ~ /^(your[-_ ].*|.*[-_ ]here|x+|=+)$/) { if (v == raw) return; st = "ref" }
    if (short && (tolower(v) ~ /^(yes|no|on|off)$/ || v ~ /^[01]$/ && norm(k) ~ /allow|random|require|enable|disable/)) return
    if (!short && !sens(k)) {
        if (st != "inline") return
        t = vk(v)
        if (t == "pem" || t == "sk" || t == "github" || t == "slack" || t == "aws_akid" || t == "google_api") { if (length(v) < 20) return }
        else if (t != "uri_pw") return
    }
    if (n >= MAXE) { stop = 1; return }
    n++
    if (st == "inline" && APP) printf "R%d|inline|%s|%s\n", ln, vk(v), p
    else if (st == "inline") { printf "K%d|inline|%s|%s\n", ln, vk(v), p; printf "V%s\n", v }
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
# APP is the class of an .env or Compose file, which has more: "export KEY=value", quoted list items, passwords on command
# lines, and passwords so short that a digest would give them away. They come without one. CRED_ENV is the .env file
# whose variables count in a Compose file.
CRED_AWK_KV='
BEGIN {
    sp = 0; sect = ""; CENV = ENVIRON["CRED_ENV"]
    if (CENV != "") while ((getline line < CENV) > 0 && (size += length(line)) < 1048576) {
        sub(/\r$/, "", line); sub(/^[ \t]*(export[ \t]+)?/, "", line)
        if (!match(line, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*/)) continue
        k = substr(line, 1, RLENGTH); sub(/[ \t]*=.*/, "", k); v = substr(line, RLENGTH + 1)
        q = substr(v, 1, 1)
        if ((q == "\"" || q == SQ) && (j = index(substr(v, 2), q))) v = substr(v, 2, j - 1)
        else { sub(/^#.*|[ \t]+#.*/, "", v); sub(/[ \t]+$/, "", v) }
        if (v == "") delete own[k]; else own[k] = v
    }
}
function kp(k,   i, p) { p = sect; for (i = 1; i <= sp; i++) p = jc(p, skey[i]); return substr(jc(p, k), 1, MAXK) }
# Reports the passwords that a command line gives to the client of a database, or to Redis. The words can be on lines of
# their own. Returns whether there was one.
function command(s,   w, b, k, v, found) {
    while (match(s, /[^]["\047 ,\t]+/)) {
        w = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        b = w; sub(/^.*\//, "", b)
        k = (w ~ /^--/ ? "" : opt); v = w; opt = ""
        if (k != "") ;
        else if (w == "--requirepass") opt = "requirepass"
        else if (w ~ /^--requirepass=./) { k = "requirepass"; v = substr(w, 15) }
        else if (w ~ /^(PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH)=./) { k = substr(w, 1, index(w, "=") - 1); v = substr(w, index(w, "=") + 1) }
        else if (b ~ /^(mysql|mariadb)(-?(admin|dump|check))?$/) prog = "mysql"
        else if (b ~ /^mongo(sh|dump)?$/) prog = "mongo"
        else if (b ~ /^(redis|valkey|keydb)-cli$/) prog = "redis"
        else if (prog == "redis" && w ~ /^(-a|--pass)$/) opt = "--pass"
        else if (prog == "mongo" && w ~ /^(-p|--password)$/) opt = "--password"
        else if (prog != "" && w ~ /^--password=./) { k = "--password"; v = substr(w, 12) }
        else if (prog == "mysql" && w ~ /^-p./) { k = "--password"; v = substr(w, 3) }
        if (k == "") continue
        found = 1
        # A shell in the container puts in the value of "$$NAME".
        if (v !~ /^[$][$][A-Za-z_{(]/) cand(kp(k), k, v, NR)
        if (stop) exit
    }
    return found
}
{
    line = $0; sub(/\r$/, "", line)
    t = line; sub(/^[ \t]+/, "", t)
    if (t == "") next
    c1 = substr(t, 1, 1)
    if (c1 == "#" || c1 == ";") next
    ind = length(line) - length(t)
    tt = t; sub(/[ \t]+$/, "", tt)
    if (c1 == "[" && length(tt) >= 2 && substr(tt, length(tt), 1) == "]") {
        # In YAML it is a list, which has quotes or commas or stands below its key.
        if (APP) command(t)
        if (APP || ind > 0 || tt ~ /[",\047]/) next
        sect = substr(tt, 2, length(tt) - 2); sub(/^[ \t]+/, "", sect); sub(/[ \t]+$/, "", sect)
        sect = sanc(sect); sp = 0; next
    }
    if (c1 == "-") {
        c2 = substr(t, 2, 1)
        if (c2 == "" || c2 == " " || c2 == "\t") {
            r = substr(t, 2); r2 = r; sub(/^[ \t]+/, "", r2)
            ind = ind + 1 + length(r) - length(r2); t = r2
            if (t == "") next
            if (APP) {
                item = t; sub(/[ \t]+$/, "", item)
                if (item ~ /^"[A-Za-z_][A-Za-z0-9_]*=[^"]*"$/ || item ~ ("^" SQ "[A-Za-z_][A-Za-z0-9_]*=[^" SQ "]*" SQ "$")) t = substr(item, 2, length(item) - 2)
            }
        }
    } else if (APP) sub(/^export[ \t]+/, "", t)
    if (APP) {
        if (t ~ /^["\047]?[A-Za-z0-9_.-]+["\047]?[ \t]*:([ \t]|$)/ || c1 != "-" && t ~ /^[A-Za-z_][A-Za-z0-9_.]*=/) prog = opt = ""
        while (sp > 0 && sind[sp] >= ind) sp--
        if (command(t)) next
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
    while (sp > 0 && sind[sp] >= ind) sp--
    k = sanc(lastname(k, v))
    if (k == "") next
    if (v == "" && sep == pc || v ~ /^[|>][-+0-9]*$/) { sp++; skey[sp] = k; sind[sp] = ind; next }
    q = substr(v, 1, 1)
    if (q == "\"" || q == SQ) { r = substr(v, 2); j = index(r, q); if (j > 0) v = substr(r, 1, j - 1); else v = r }
    else {
        j = index(v, " #"); if (j > 0) v = substr(v, 1, j - 1)
        j = index(v, "\t#"); if (j > 0) v = substr(v, 1, j - 1)
        sub(/[ \t]+$/, "", v)
    }
    cand(kp(k), k, v, NR)
    if (stop) exit
}
'
CRED_AWK_GIT='
{
    line = $0; sub(/\r$/, "", line); sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    j = index(line, "://"); if (j <= 1) next
    sc = substr(line, 1, j - 1); rest = substr(line, j + 3)
    if (sc !~ /^[A-Za-z][A-Za-z0-9+.-]*$/) next
    hp = rest; k = index(rest, "/"); if (k > 0) hp = substr(rest, 1, k - 1)
    at = 0; s = hp; off = 0
    while ((m = index(s, "@")) > 0) { at = off + m; s = substr(s, m + 1); off += m }
    if (at == 0) next
    ui = substr(hp, 1, at - 1); host = substr(hp, at + 1)
    # With an "@" after the "/", what looks like the host can be a part of the password.
    if (k > 0 && index(substr(rest, k), "@") > 0) host = "_"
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
    case "$2" in
        *'|'*|*[[:cntrl:]]*)
            if [ "$4" = app ]; then unread "a .env or Compose file" "a path with unusual characters"; fi
            return 0 ;;
    esac
    if [ ! -f "$1" ] || [ -L "$1" ]; then return 0; fi
    if [ ! -r "$1" ] && [ "$4" != "app" ]; then return 0; fi
    if ! cred_inroot "$6" || ! cred_nolink "$6" "${1#"$6"/}"; then return 0; fi
    _cf_m=$(cred_stat "$1") || return 0
    CRED_NF=$((CRED_NF + 1))
    _cf_d=$(cred_dirs "$6" "$7" "${2#"$7"/}")
    printf '%s\n' "$_cf_d"
    printf 'file|%s|%s|%s|%s\n' "$2" "$3" "$5" "$_cf_m"
    _cf_s="${_cf_m#*|*|*|}"; _cf_s="${_cf_s%%|*}"
    case "$_cf_s" in ''|*[!0-9]*) _cf_s=0 ;; esac
    if [ "$_cf_s" -gt "$CRED_MAX" ]; then printf 'trunc|%s\n' "$2"; fi
    case "$4" in
        json) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 "$CRED_AWK_LIB$CRED_AWK_JSON" 2>/dev/null | cred_entries "$2" ;;
        kv) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 -v SQ="'" "$CRED_AWK_LIB$CRED_AWK_KV" 2>/dev/null | cred_entries "$2" ;;
        app)
            # What a repository has is in every copy of it, whatever the mode of the file says.
            app_git "$1" "$6" "$2" "$_cf_s" 2>/dev/null
            _cf_g="$gt_said"
            if [ -n "$_cf_g" ]; then printf '%s\n' "$_cf_g"; fi
            case "$_cf_g" in git*differs) _cf_g="" ;; esac
            if [ ! -r "$1" ] || { [ "${_cf_g%%|*}" != "git" ] && ! app_shared "$_cf_m" "$_cf_d"; }; then
                printf 'closed|%s\n' "$2"
            else
                _cf_e=""
                if [ "$3" = compose_file ] && disk_file "$_ap_r" "${2%/*}/.env"; then _cf_e="$_ap_r$rp_path"; fi
                head -c "$CRED_MAX" "$1" 2>/dev/null | CRED_ENV="$_cf_e" awk -v APP="$3" -v MAXE=64 -v MAXK=160 -v SQ="'" "$CRED_AWK_LIB$CRED_AWK_KV" 2>/dev/null | cred_entries "$2"
                if grep -q 'env_file' "$1" && grep -Eq "[[:space:]\"'/]\.env[\"']?[[:space:]]*(#.*)?\$" "$1"; then printf 'env_file|%s\n' "$2"; fi
            fi ;;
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
    if answers "$1" /app; then cred_gateway "$1/app" /app - "$1/app" /app; fi
    for _sy_b in /opt /srv /data/coolify/applications; do
        if ! answers "$1" "$_sy_b"; then continue; fi
        for _sy_d in "$1$_sy_b"/*; do
            _sy_p="${_sy_d#"$1"}"
            case "$_sy_p" in *'|'*|*[[:cntrl:]]*) continue ;; esac
            if ! answers "$1" "$_sy_p" || [ -L "$_sy_d" ] || [ ! -d "$_sy_d" ]; then continue; fi
            cred_gateway "$_sy_d" "$_sy_p" - "$_sy_d" "$_sy_p"
        done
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
            if ! answers "$1" "$_ec_h"; then continue; fi
            # Without links: a command that changes a file asks first whether it is still in its place.
            _ec_r=$(CDPATH= cd -P "$1$_ec_h" 2>/dev/null && pwd -P) || continue
            case "$_ec_r" in "$CRED_ROOT_REAL"/?*) _ec_h="${_ec_r#"$CRED_ROOT_REAL"}" ;; *) continue ;; esac
            case "$_ec_h" in *'|'*|*[[:cntrl:]]*) continue ;; esac
            case "$_ec_seen" in *"|$_ec_h|"*) continue ;; esac
            _ec_seen="$_ec_seen$_ec_h|"
            _ec_n=$((_ec_n + 1))
            if [ "$_ec_n" -gt 256 ]; then break; fi
            case "$_ec_u" in *'|'*|*[[:cntrl:]]*) _ec_u="-" ;; esac
            cred_home "$1" "$_ec_h" "$_ec_u"
        done < "$2"
    fi
    cred_system "$1"
    return 0
}
# <<< kyuu credential_files v1

# >>> application files, programs and websites
NL='
'
TAB=$(printf '\t')

# The accounts of a host decide how many files, links and settings there are to look at.
lt_end=""
time_for() {
    # $1 seconds that a section has from now on.
    lt_for="$1"; lt_end=""
    if read -r lt_now _ </proc/uptime; then lt_end=$((${lt_now%%.*} + lt_for)); fi
} 2>/dev/null

late() {
    # $1 what is not read once the time is up.
    if [ -z "$lt_end" ] || ! read -r lt_now _ </proc/uptime || [ "${lt_now%%.*}" -lt "$lt_end" ]; then return 1; fi
    unread "$1" "reading stopped after $lt_for seconds"
}

gone_drives() {
    # $1 root directory of a program, $2 its mounts: prints the places of network drives that do not answer, each with a
    # "|" behind it. A look at a place of autofs would mount what belongs there. Nothing ends a program that waits for
    # the answer of some drives, so nobody waits for it, and it runs in a shell of its own, which has no pipe of this one.
    { [ -r "$2" ] && awk -v root="$1" '
        { kind[$2] = $3 }
        END {
            for (place in kind) {
                net = kind[place] ~ /^(nfs4?|cifs|smb3|smbfs|ncpfs|9p|afs|ceph|glusterfs|lustre|beegfs|ocfs2|gfs2|virtiofs|vboxsf|fuse|fuse\..*)$/
                if (net) n++
                if (net || kind[place] == "autofs") print (net && n <= 100 ? "ask" : "gone"), root place
            }
        }' "$2"; } 2>/dev/null | {
        gd_asked=""
        while read -r gd_do gd_place; do
            printf '%s %s\n' "$gd_do" "$gd_place"
            if [ "$gd_do" = gone ]; then continue; fi
            gd_asked=1
            sh -c 'timeout 3 ls -a "$(printf %b "$1")" >/dev/null || case "$?" in 124|127|143) exit ;; esac; printf "here %s\n" "$1"' sh "$gd_place" 2>/dev/null &
        done
        echo all
        if [ -n "$gd_asked" ]; then sh -c 'sleep 4; echo late' 2>/dev/null & fi
    } | {
        gd_open="|"; gd_all=""
        while read -r gd_do gd_place; do
            case "$gd_do" in
                gone) printf '%b|' "$gd_place" ;;
                ask) gd_open="$gd_open$gd_place|" ;;
                here) gd_open="${gd_open%%"|$gd_place|"*}|${gd_open#*"|$gd_place|"}" ;;
                all) gd_all=1 ;;
                late) break ;;
            esac
            if [ -n "$gd_all" ] && [ "$gd_open" = "|" ]; then break; fi
        done
        printf '%b' "${gd_open#|}"
    }
}
# Whoever looks at a drive whose server is gone waits for ever, so nothing below these places is touched.
GONE_DRIVES="|$(gone_drives "$ROOT_PREFIX" "$ROOT_PREFIX/proc/mounts")"

real_path() {
    # $1 root directory of a program, $2 path as the program sees it: puts the path without links into rp_path, and
    # the directories on the way and the file into rp_via, a line for each. rp_gone is the place in GONE_DRIVES that the
    # path leads to. rp_odd is set for a name that the output cannot have: accounts choose names, also some that look
    # like lines of this script.
    rp_path=""; rp_via=""; rp_rest="$2"; rp_links=0; rp_gone=""; rp_odd=""
    if [ "${#2}" -gt 4096 ]; then return 1; fi
    while [ -n "$rp_rest" ]; do
        rp_part="${rp_rest%%/*}"
        case "$rp_rest" in */*) rp_rest="${rp_rest#*/}" ;; *) rp_rest="" ;; esac
        case "$rp_part" in
            ""|.) continue ;;
            ..) rp_path="${rp_path%/*}"; continue ;;
            *"|"*|*[[:cntrl:]]*) rp_odd="a path with unusual characters"; return 1 ;;
        esac
        case "$GONE_DRIVES" in *"|$1$rp_path/$rp_part|"*) rp_gone="$rp_path/$rp_part"; return 1 ;; esac
        if [ -L "$1$rp_path/$rp_part" ]; then
            rp_links=$((rp_links + 1))
            if [ "$rp_links" -gt 40 ]; then return 1; fi
            rp_to=$(readlink "$1$rp_path/$rp_part" 2>/dev/null) || return 1
            case "$rp_to" in /*) rp_path="" ;; esac
            rp_rest="$rp_to/$rp_rest"
            continue
        fi
        rp_path="$rp_path/$rp_part"
        rp_via="$rp_via$1$rp_path$NL"
    done
    [ -n "$rp_path" ] && [ -e "$1$rp_path" ]
}

answers() {
    # $1 root directory, $2 path: whether something is there. Says when its drive does not answer.
    if real_path "$1" "$2"; then return 0; fi
    if [ -n "$rp_gone" ]; then unread "$rp_gone" "its drive is not there"; fi
    return 1
}

RP_KNOWN="|"
only_root() {
    # After real_path: puts the owner of the file into rp_uid, and root into rp_by when only root can change the file
    # and what leads to it. rp_up is the same for what leads to it.
    rp_uid=""; rp_by=root
    while [ -n "$rp_via" ]; do
        rp_up="$rp_by"
        rp_at="${rp_via%%"$NL"*}"; rp_via="${rp_via#*"$NL"}"
        case "$RP_KNOWN" in *"|$rp_at|"*) rp_uid=0; continue ;; esac
        rp_stat=$(cred_stat "$rp_at") || rp_stat="|"
        rp_uid="${rp_stat#*|}"; rp_uid="${rp_uid%%|*}"
        case "${rp_stat%%|*}|$rp_uid" in
            *[2367]?"|"*|*[2367]"|"*) rp_by=- ;;
            *"|0") RP_KNOWN="$RP_KNOWN$rp_at|" ;;
            *) rp_by=- ;;
        esac
    done
    [ "$rp_by" = root ]
}

app_shared() {
    # $1 mode and owner of a file, $2 the "dir" lines of its directories: whether every account may read the file.
    case "${1%%|*}" in *[4567]) ;; *) return 1 ;; esac
    printf '%s\n' "$2" | awk -F'|' 'NF && substr($3, length($3)) !~ /[1357]/ { c = 1 } END { exit c }'
}

app_blob() {
    # $1 file, $2 its size: the name that git gives to its content.
    { printf 'blob %s\000' "$2"; cat "$1"; } | if command -v sha1sum >/dev/null 2>&1; then sha1sum; else shasum; fi | cut -c1-40
}

gt_repo=""; gt_has=""; gt_index=""
app_index() {
    # $1 directory .git as the audit sees it, $2 what to call it: puts where the index has the files of _ap_all into
    # gt_has, "place|path" in each line. The index is read here because git runs programs that the settings of a
    # repository name.
    gt_has=""; gt_index="$1/index"
    if ! disk_file "$_ap_r" "${1#"$_ap_r"}/config"; then
        if [ -e "$1/config" ]; then unread "$2/config" "cannot be read"; fi
        return 0
    fi
    if ! grep -q '^\[remote ' "$_ap_r$rp_path"; then return 0; fi
    if grep -Eiq '^[[:space:]]*objectformat[[:space:]]*=[[:space:]]*sha256' "$_ap_r$rp_path"; then unread "$2/index" "SHA-256"; return 0; fi
    if [ ! -L "$gt_index" ] && [ ! -e "$gt_index" ]; then return 0; fi
    if ! disk_file "$_ap_r" "${gt_index#"$_ap_r"}"; then unread "$2/index" "cannot be read"; return 0; fi
    gt_index="$_ap_r$rp_path"
    if [ "$(od -An -tu1 -j7 -N1 "$gt_index" | tr -d ' ')" = 4 ]; then unread "$2/index" "format 4"; return 0; fi
    _gt_z=$(cred_stat "$gt_index") || return 0
    _gt_z="${_gt_z#*|*|*|}"
    if [ "${_gt_z%%|*}" -gt "$((CRED_MAX * 8))" ]; then unread "$2/index" "more than 32 MB"; return 0; fi
    # Each entry ends with 20 bytes for the content, two with flags and the length of the path, the path, and a zero
    # byte. A file whose changes git has been told to overlook has two more bytes with flags.
    gt_has=$({ printf '%s\n\n' "$_ap_all"; tr '\000' '\n' < "$gt_index"; } | APP_REPO="$gt_repo/" awk '
        BEGIN { repo = ENVIRON["APP_REPO"]; list = 1 }
        list {
            if ($0 == "") { list = 0; next }
            if (index($0, repo) != 1) next
            path = substr($0, length(repo) + 1); n = length(path) % 256; key = path
            if (n != 0 && n != 10) { key = sprintf("%c", n) path; size[length(key)] = 1 }
            want[path] = 1; keys[key] = path; end[substr(key, length(key) - 3)] = 1
            next
        }
        $0 == "link" { print "split" }
        length($0) > 3 && substr($0, length($0) - 3) in end {
            if ($0 in keys) print at - 22 + length($0) - length(keys[$0]) "|" keys[$0]
            else if ($0 in want) print "overlooked|" $0
            else for (n in size) if (length($0) > n + 0) {
                key = substr($0, length($0) - n + 1)
                if (key in keys) { print at + length($0) - length(keys[key]) - 22 "|" keys[key]; break }
            }
        }
        { at += length($0) + 1 }')
    # An index that names another file in its part "link" has most of its entries there.
    case "$NL$gt_has$NL" in *"${NL}split$NL"*) unread "$2/index" "it is in two files" ;; esac
}

app_git() {
    # $1 real path, $2 real base, $3 display path, $4 size: puts into gt_said which repository tracks the file, if that
    # has a copy elsewhere, and whether it has another version of the file.
    gt_said=""; _gt_d="${1%/*}"
    until real_path "$_ap_r" "${_gt_d#"$_ap_r"}/.git" && [ -e "$_ap_r$rp_path" ]; do
        if [ "$_gt_d" = "$2" ] || [ -z "$_gt_d" ]; then return 0; fi
        _gt_d="${_gt_d%/*}"
    done
    _gt_n="${3%"${1#"$_gt_d"}"}"
    if [ ! -d "$_ap_r$rp_path" ]; then unread "$_gt_n/.git" "its repository is elsewhere"; return 0; fi
    if [ "$_gt_d" != "$gt_repo" ]; then gt_repo="$_gt_d"; app_index "$_ap_r$rp_path" "$_gt_n/.git"; fi
    case "$NL$gt_has$NL" in *"|${1#"$_gt_d"/}$NL"*) ;; *) return 0 ;; esac
    _gt_at=$(printf '%s\n' "$gt_has" | APP_PATH="${1#"$_gt_d"/}" awk '{ i = index($0, "|") } substr($0, i + 1) == ENVIRON["APP_PATH"] { print substr($0, 1, i - 1); exit }')
    gt_said="git|$3|$_gt_n"
    case "$_gt_at" in
        *[!0-9]*) ;;
        *) if [ "$(od -An -v -tx1 -j"$_gt_at" -N20 "$gt_index" | tr -d ' \n')" = "$(app_blob "$1" "$4")" ]; then return 0; fi ;;
    esac
    gt_said="$gt_said|differs"
}

app_from() {
    # $1 directory: prints from where to search below it, without the places in GONE_DRIVES.
    case "$GONE_DRIVES" in
        *"|$1|"*) unread "${1#"$_ap_r"}" "its drive is not there" ;;
        *"|$1/"*) for af_d in "$1"/* "$1"/.[!.]*; do app_from "$af_d"; done ;;
        *) printf '%s\n' "$1" ;;
    esac
}

app_places() {
    # Prints the directories that people deploy applications to. The search stays on the disk where it begins, so other
    # disks are named here.
    for _ap_d in "$_ap_r"/*; do
        case "${_ap_d#"$_ap_r"/}" in
            bin|boot|dev|etc|lib|lib32|lib64|libx32|lost+found|proc|run|sbin|snap|sys|tmp|usr|var) ;;
            *) app_from "$_ap_d" ;;
        esac
    done
    for _ap_d in /.env /etc/dokploy /usr/local /usr/share/nginx /var/www; do app_from "$_ap_r$_ap_d"; done
    awk -v root="$_ap_r" '
        $3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs)$/ && $2 !~ /^\/(boot|dev|etc|proc|run|snap|sys|usr|var)?(\/|$)/ {
            print root $2
        }' "$_ap_r/proc/mounts" 2>/dev/null | while IFS= read -r _ap_d; do app_from "$(printf %b "$_ap_d")"; done
}

app_search() {
    # $@ directories: prints the .env and Compose files below them and those of _ap_x, and "link" lines.
    {
        if [ -n "$_ap_x" ]; then printf '%s\n' "$_ap_x"; fi
        # shellcheck disable=SC2086
        if $_ap_run find "$@" -xdev -maxdepth 8 \
            \( -type d -name "*$NL*" -prune -exec echo "unread|a folder|a path with unusual characters" \; \) -o \
            \( -type d \( -name node_modules -o -name vendor -o -name .git -o -name .cache -o -name .npm -o -name .cargo \
                -o -name .rustup -o -name .venv -o -name venv -o -name site-packages -o -name __pycache__ \) -prune \) -o \
            \( \( -type f -o -type l \) \( -name .env -o -name '.env~' -o -name '.env.*' -o -name '*.env' -o -name 'compose.yml' -o -name 'compose.yaml' \
                -o -name 'compose.*.yml' -o -name 'compose.*.yaml' -o -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' \) \
                ! -name '*example*' ! -name '*sample*' ! -name '*template*' ! -name '*.dist*' ! -name '*.tmpl*' ! -name '*.tpl*' -print \) 2>/dev/null; then :; else
            case "$?" in 124|143) unread ".env and Compose files" "the search stopped after 20 seconds" ;; esac
        fi
    } | awk 'NR > 2000 { print "unread|.env and Compose files|more than 2000"; exit } { print }' | while IFS= read -r _ap_f; do
        case "$_ap_f" in "unread|"*) printf '%s\n' "$_ap_f"; continue ;; esac
        if late ".env and Compose files"; then break; fi
        if real_path "$_ap_r" "${_ap_f#"$_ap_r"}"; then
            # A tool that deploys releases keeps the file in one place, with a link in every release.
            if [ -f "$_ap_r$rp_path" ] && [ "$_ap_f" != "$_ap_r$rp_path" ]; then
                printf 'link|%s|%s\n' "${_ap_f#"$_ap_r"}" "$rp_path"
                _ap_f="$_ap_r$rp_path"
            fi
        elif [ -n "$rp_gone" ]; then
            unread "$rp_gone" "its drive is not there"
            continue
        elif [ -n "$rp_odd" ]; then
            unread "a .env or Compose file" "$rp_odd"
            continue
        fi
        printf '%s\n' "$_ap_f"
    done | sort -u
}

# emit_app_files ROOT CONTAINERS: the .env and Compose files of applications, wherever they were deployed to: owner,
# mode and the names of the keys. A file that not every account may read is listed and not opened. A "link" line has
# another name of a file, or of a directory that a container has, and where it is.
emit_app_files() {
    _ap_r="$1"; _ap_b="$2"
    if [ -z "$_ap_r" ] && [ ! -d /proc/1 ]; then unread ".env and Compose files" "read on Linux only"; return 0; fi
    time_for 30
    # Compose files of running containers can have any name.
    _ap_x=$(printf '%s\n' "$_ap_b" | awk '
        $1 == "label" && $3 ~ /^com\.docker\.compose\.project\.config_files=/ {
            sub(/^[^=]*=/, "")
            n = split($0, files, ",")
            for (i = 1; i <= n; i++) if (files[i] ~ /^\//) print files[i]
        }')
    _ap_all=$(app_places)
    printf '%s\n' "$_ap_all" | grep '^unread|' | sort -u
    set --
    wf_ifs="$IFS"; IFS="$NL"; set -f
    for _ap_d in $_ap_all; do
        case "$_ap_d" in "unread|"*) continue ;; esac
        if [ ! -L "$_ap_d" ] && [ -e "$_ap_d" ]; then set -- "$@" "$_ap_d"; fi
    done
    IFS="$wf_ifs"; set +f
    if [ "$#" -eq 0 ]; then return 0; fi
    _ap_run=""
    if timeout 5 true >/dev/null 2>&1; then _ap_run="timeout 20"; fi
    CRED_NF=0
    CRED_ROOT_REAL=""
    if [ -n "$_ap_r" ]; then CRED_ROOT_REAL=$(CDPATH= cd -P "$_ap_r" 2>/dev/null && pwd -P) || return 0; fi
    _ap_all=$(app_search "$@")
    _ap_n=0
    printf '%s\n' "$_ap_all" | while IFS= read -r _ap_f; do
        case "$_ap_f" in
            "") continue ;;
            "unread|"*|"link|"*) printf '%s\n' "$_ap_f"; continue ;;
        esac
        if late ".env and Compose files"; then break; fi
        _ap_p="${_ap_f#"$_ap_r"}"
        case "$_ap_p" in *.yml|*.yaml) _ap_c=compose_file ;; *) _ap_c=dotenv ;; esac
        _ap_n=$((_ap_n + 1))
        if [ "$_ap_n" -gt 200 ]; then
            unread ".env and Compose files" "more than 200"
            break
        fi
        _ap_t="${_ap_p#/}"
        case "$_ap_t" in */*) _ap_t="/${_ap_t%%/*}" ;; *) _ap_t="" ;; esac
        cred_file "$_ap_f" "$_ap_p" "$_ap_c" app - "$_ap_r$_ap_t" "$_ap_t"
    done
    printf '%s\n' "$_ap_b" | grep -o '"Source":"/[^"]*"' | cut -d'"' -f4 | sort -u | head -n 500 | while IFS= read -r _ap_f; do
        if real_path "" "$_ap_f" && [ "$rp_path" != "$_ap_f" ]; then printf 'link|%s|%s\n' "$_ap_f" "$rp_path"; fi
    done
    return 0
}

# emit_programs: the accounts other than root that programs, services and jobs run as, and the files and directories
# they work with. Of a command line, only the names of things that exist are printed.
emit_programs() {
    if ! is_root; then unread "the programs that use them" "permission denied"; return 0; fi
    time_for 15
    {
        cat /proc/[0-9]*/status 2>/dev/null | awk '
            $1 == "Name:" { name = $2; gsub(/[|\001-\037\177]/, "_", name) }
            $1 == "Pid:" { pid = $2 }
            $1 == "Uid:" { uid = $3 }
            $1 == "Gid:" { gid = $3 }
            $1 == "Groups:" && uid > 0 {
                list = gid
                for (i = 2; i <= NF; i++) if ($i != gid) list = list "," $i
                print pid, name "|" uid "|" list
            }' | while read -r pr_pid pr_who; do
            if late "the programs that use them"; then break; fi
            # The paths of a container are not those of the host.
            # shellcheck disable=SC3013
            [ "/proc/$pr_pid/root" -ef /proc/1/root ] || continue
            pr_cwd=$(readlink "/proc/$pr_pid/cwd" 2>/dev/null) || continue
            case "$pr_cwd" in *"|"*|*[[:cntrl:]]*) ;; *) printf 'program|%s|%s\n' "$pr_who" "$pr_cwd" ;; esac
            { tr '\000' '\n' < "/proc/$pr_pid/cmdline" | sed 's/^-*[A-Za-z-]*=//' | program_paths "$pr_who"; } 2>/dev/null || true
        done
        # What does not run now: other services, the workers of PHP, and the jobs of cron.
        {
            systemctl show '*.service' -p User -p WorkingDirectory -p ExecStart 2>/dev/null </dev/null | awk '
                function put() { if (user != "") print user " systemd " text; user = text = "" }
                { k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2) }
                k == "User" { user = v }
                k == "WorkingDirectory" || k == "ExecStart" { text = text " " v }
                NF == 0 { put() }
                END { put() }'
            for pr_f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
                if [ -f "$pr_f" ] && [ -r "$pr_f" ]; then sed "s|^|${pr_f##*/} cron |" "$pr_f"; fi
            done
            cat /etc/crontab /etc/cron.d/* 2>/dev/null | awk '$1 ~ /^@/ { print $2, "cron", $0 } $1 ~ /^[0-9*]/ { print $6, "cron", $0 }'
            cat /etc/php/*/fpm/pool.d/*.conf /etc/php-fpm.d/*.conf /www/server/php/*/etc/php-fpm.conf 2>/dev/null | awk '
                function put() { if (user != "") print user, "php-fpm", group; user = group = "" }
                /^[ \t]*\[/ { put() }
                { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(;.*)?$/, "", v) }
                k == "user" { user = v }
                k == "group" { group = v }
                END { put() }'
        } | while read -r pr_user pr_name pr_text; do
            if late "the programs that use them"; then break; fi
            case "$pr_user" in root|0|*[!a-zA-Z0-9._-]*) continue ;; esac
            pr_uid=$(id -u "$pr_user" 2>/dev/null) || continue
            pr_gid=$(id -g "$pr_user" 2>/dev/null)
            pr_more=$(id -G "$pr_user" 2>/dev/null | awk -v gid="$pr_gid" '{ for (i = 1; i <= NF; i++) if ($i != gid) printf ",%s", $i }')
            if [ "$pr_name" = php-fpm ]; then
                # A pool can have another group than its account.
                if [ -n "$pr_text" ]; then pr_gid=$(awk -F: -v g="$pr_text" '$1 == g || $3 == g { print $3; exit }' /etc/group); fi
                printf 'program|php-fpm|%s|%s%s|/\n' "$pr_uid" "$pr_gid" "$pr_more"
                continue
            fi
            pr_who="$pr_name|$pr_uid|$pr_gid$pr_more"
            printf '%s\n' "$pr_text" | tr -s ' \t;&|()<>"=:,' '\n' | program_paths "$pr_who"
        done
    } | sort -u | awk 'NR > 1000 { print "unread|the programs that use them|more than 1000"; exit } { print }'
}

program_paths() {
    # $1 program and account. Reads words, prints those that name an existing file outside of the system directories.
    sed -n '/^\/./p' | sort -u | head -n 32 | while IFS= read -r pp_p; do
        case "$pp_p" in
            *'|'*) continue ;;
            /etc/dokploy/*|/etc/litellm/*) ;;
            /bin/*|/dev/*|/etc/*|/lib*|/proc/*|/run/*|/sbin/*|/sys/*|/usr/bin/*|/usr/lib*|/usr/sbin/*) continue ;;
        esac
        if real_path "" "$pp_p"; then
            printf 'program|%s|%s\n' "$1" "$pp_p"
            if [ "$rp_path" != "$pp_p" ]; then printf 'program|%s|%s\n' "$1" "$rp_path"; fi
        fi
    done
}

# A line of a configuration file is reduced to its number, and the name and arguments of a directive that decides which
# files a website hands out. Everything else can be a password, also the first word of a line: a "map" lists keys.
#
# NGINX_AWK reads words up to ";", "{" or "}" and hands them to put(). Blocks other than BLOCKS are left out.
NGINX_AWK="$AWK_RANDOM"'
function finish(c) {
    if (skip) { if (c == "{") skip++; else if (c == "}") skip-- }
    else if (c == "{" && (n == 0 || W[1] !~ BLOCKS)) {
        if (n && W[1] ~ /_by_lua_block$/) { lua = 1; put(";") } else skip = 1
    } else {
        if (c == "{") deep++; else if (c == "}") deep--
        put(c)
    }
    n = 0
}
{
    line = $0; len = length(line); i = 1
    while (i <= len) {
        c = substr(line, i, 1)
        if (lua) {
            if (q != "") { if (c == "\\") i++; else if (c == q) q = "" }
            else if (c == "-" && substr(line, i + 1, 1) == "-") break
            else if (c == "\"" || c == SQ) q = c
            else if (c == "{") lua++
            else if (c == "}") lua--
            i++; continue
        }
        if (q != "") {
            if (c == "\\") { w = w c substr(line, i + 1, 1); i += 2; continue }
            if (c == q) { q = ""; W[++n] = w; w = ""; i++; continue }
            w = w c; i++; continue
        }
        if (c ~ /[ \t\r;{}]/ || (c == "#" && w == "")) {
            if (c == "{" && w ~ /\$$/) { j = index(substr(line, i), "}"); w = w substr(line, i, j); i += (j ? j : 1); continue }
            if (w != "") { W[++n] = w; w = "" }
            if (c == "#") break
            if (c == ";" || c == "{" || c == "}") finish(c)
            i++; continue
        }
        if (w == "" && (c == "\"" || c == SQ)) { q = c; i++; continue }
        if (c == "\\") { w = w c substr(line, i + 1, 1); i += 2; continue }
        w = w c; i++
    }
    if (lua) q = ""
    else if (q != "") w = w " "
    else if (w != "") { W[++n] = w; w = "" }
}
'
WEB_AWK_NGINX='
BEGIN { BLOCKS = "^(http|server|location|if)$" }
function most(m) { if (n > m) n = m }
function put(end,   i, out, d) {
    if (n == 0) { if (end == "}") print NR "\t}"; return }
    d = W[1]
    if (d !~ /^(http|include|user|server|listen|server_name|location|if|return|rewrite|root|alias|try_files|allow|deny|satisfy|auth_basic|auth_request|internal|perl|stub_status|content_by_[a-z_]+|[a-z]+_pass|set|fastcgi_param)$/) d = "other"
    if (d == "fastcgi_param" && W[2] ~ /^PHP_(ADMIN_)?(VALUE|FLAG)$/ && index(W[3], "engine")) W[3] = "engine"
    else if (d == "fastcgi_param" && W[2] != "SCRIPT_FILENAME") d = "other"
    out = NR "\t" d
    if (d == "if") { if (W[2] !~ /^\(\$(uri|request_uri|document_uri)$/ || index(W[4], "=")) n = 1 }
    else if (d == "return") { if (W[2] !~ /^[0-9][0-9][0-9]$/) W[2] = "url"; most(2) }
    else if (d == "rewrite") { W[3] = (n > 3 ? W[4] : ""); n = (n > 3 ? 3 : 2) }
    else if (d == "auth_basic") { if (W[2] != "off") W[2] = "on"; most(2) }
    else if (d == "set") { if (tolower(W[2]) !~ /^\$[a-z0-9_]*(root|dir|path)$/) n = 1; else { if (W[3] !~ /^\//) W[3] = "other"; most(3) } }
    else if (d == "fastcgi_param") { if (W[3] != "engine") W[3] = (W[3] ~ /\$(fastcgi_script_name|real_script_name|uri|document_uri|request_filename)$/ ? "file" : "other"); most(3) }
    else if (d ~ /^(include|user|root|alias|allow|deny|satisfy)$/) most(2)
    else if (d == "location") most(3)
    else if (d == "try_files") { for (i = 2; i <= n; i++) sub(/\?.*/, "?", W[i]) }
    else if (d !~ /^(listen|server_name)$/) n = 1
    for (i = 2; i <= n; i++) out = out "\t" (d ~ /^(if|location|rewrite|try_files)$/ ? address(W[i]) : W[i])
    print out (end == ";" ? "" : "\t" end)
}
END { exit (deep || skip || lua || q != "" ? 3 : 0) }
'"$NGINX_AWK"
WEB_AWK_APACHE="$AWK_RANDOM"'
function handler(h) { return tolower(h) ~ /^(application\/x-httpd-(ea-)?php[0-9]*|php[0-9]*-script|proxy:(unix|fcgi):.*)$/ ? "php" : "other" }
{
    line = $0; sub(/\r$/, "", line)
    if (more != "") { line = more " " line; more = "" }
    if (line ~ /\\$/) { more = substr(line, 1, length(line) - 1); next }
    sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
    if (line == "" || line ~ /^#/) next
    if (line ~ /^</ && match(line, /.*>/)) line = substr(line, 1, RLENGTH) # Apache overlooks what stands behind it
    n = 0; w = ""; q = ""; len = length(line)
    for (i = 1; i <= len; i++) {
        c = substr(line, i, 1)
        if (q != "") { if (c == q) { W[++n] = w; w = ""; q = "" } else w = w c; continue }
        if (c == "\"" && w == "") { q = c; continue }
        if (c ~ /[ \t]/) { if (w != "") { W[++n] = w; w = "" }; continue }
        w = w c
    }
    if (w != "") W[++n] = w
    if (n == 0) next
    d = tolower(W[1])
    if (d ~ /^</) deep += (d ~ /^<\// ? -1 : 1)
    if (d ~ /^<\//) { n = 1; if (d !~ /^<\/[a-z]+>$/) d = "</other" }
    else if (d ~ /^<(virtualhost|(directory|files|location)(match)?|ifmodule|ifversion|ifdefine)$/) { sub(/>$/, "", W[n]); if (W[n] == "") n-- }
    else if (d ~ /^<require(all|any|none)>$/) { sub(/>$/, "", d); n = 1 }
    else if (d ~ /^</) { d = "<other"; n = 1 }
    else if (d == "rewriterule") { if (W[3] != "-") W[3] = "path"; gsub(/(E|env|CO|cookie)=[^],]*/, "", W[4]) }
    else if (d == "redirect" || d == "redirectmatch") { if (W[2] ~ /^([0-9]+|permanent|temp|seeother|gone)$/) n = 3; else n = 2 }
    else if (d == "proxypass") { if (n > 2) { if (W[3] != "!") W[3] = "url"; n = 3 } else n = 1 }
    else if (d == "define") n = (n > 2 && W[2] ~ /^[A-Z_]*(ROOT|DIR|PATH)$/ && W[3] ~ /^\// ? 3 : 1)
    else if (d ~ /^(allow|deny)$/) { if (W[3] != "all") W[3] = "other"; if (n > 3) n = 3 }
    else if (d == "require") { if (W[2] != "all") { W[2] = "other"; n = 2 } }
    else if (d == "rewritecond") { if (W[2] !~ /^%\{(REQUEST_URI|REQUEST_FILENAME)\}$/) { W[2] = "other"; n = 2 } }
    else if (d == "authtype") n = 1
    else if (d ~ /^(sethandler|addhandler|addtype)$/) W[2] = handler(W[2])
    else if (d ~ /^php_(admin_)?flag$/) { if (tolower(W[2]) != "engine") next; W[3] = (tolower(W[3]) ~ /^(on|1)$/ ? "on" : "off"); n = 3 }
    else if (d !~ /^(include|includeoptional|serverroot|listen|servername|serveralias|documentroot|virtualdocumentroot|alias|aliasmatch|order|allowoverride|rewriteengine|user|removehandler|removetype)$/) next
    out = NR "\t" d
    for (i = 2; i <= n; i++) out = out "\t" (d ~ /^(<location|rewrite|redirect|proxypass)/ || i == 2 && d ~ /^alias/ ? address(W[i]) : W[i])
    print out
}
END { exit (deep || more != "" ? 3 : 0) }
'
WEB_AWK_CADDY="$AWK_RANDOM"'
function words(from,   i, text) {
    for (i = from; i <= n; i++) text = text "\t" address(W[i])
    return text
}
function show(text, from) {
    print text words(from) (open ? "\t{" : "")
    if (open) depth++
}
function put(   d, i, m) {
    d = (n ? W[1] : "")
    if (names != "") {
        # The brace of a website can be on a line after its names. Without one, the rest of the file is the website.
        depth = 1
        if (n == 0) { print NR "\tsite" names "\t{"; names = ""; return }
        print at "\tbare" names "\t{"; names = ""; bare = 1
    }
    if (skip) { if (open) skip++; else if (d == "}") skip--; return }
    if (d == "}") { if (depth) { depth--; print NR "\t}" } else bad = 3; return }
    # A file that a website imports begins with directives.
    if (depth == 0 && d !~ /^(@.*|abort|basic_?auth|encode|error|file_server|forward_auth|handle|handle_errors|handle_path|header|invoke|log|php_fastcgi|redir|request_body|request_header|respond|reverse_proxy|rewrite|root|route|templates|tls|try_files|uri|vars)$/) {
        if (d ~ /^\(.*\)$/) { n = 1; W[1] = substr(d, 2, length(d) - 2); show(NR "\tsnippet", 1) }
        else if (d == "import") { n = 2; show(NR "\timport", 2) }
        else if (n == 0 || d ~ /^&/) skip = open
        else {
            if (!open && W[n] ~ /,$/) { more = 1; return }
            for (i = 1; i <= n; i++) sub(/,$/, "", W[i])
            if (open) show(NR "\tsite", 1); else { names = words(1); at = NR }
        }
        return
    }
    if (d == "basicauth") d = "basic_auth"
    if (d ~ /^@/) {
        if (n == 1) { if (open) show(NR "\tmatcher\t" substr(d, 2), 2); return }
        for (i = 1; i < n; i++) W[i] = W[i + 1]
        n--; test(NR "\tmatcher\t" substr(d, 2) "\t")
    }
    else if (d ~ /^(path|path_regexp|host|file|not|remote_ip|client_ip|header|header_regexp|method|query|protocol|vars|vars_regexp|expression)$/) test(NR "\t")
    else if (d ~ /^(import|hide|bind)$/) { if (d == "import") n = 2; open = 0; show(NR "\t" d, 2) }
    else if (d == "try_files") { for (i = 2; i <= n; i++) sub(/\?.*/, "?", W[i]); open = 0; show(NR "\ttry_files\t*", 2) }
    else if (d ~ /^(root|redir|rewrite|uri|basic_auth|forward_auth|invoke|handle|handle_path|route|abort|error|respond|reverse_proxy|file_server)$/) {
        i = 2; m = "*"
        if ((n > 2 || d !~ /^(root|redir|rewrite)$/) && W[2] ~ /^([\/@]|\*$)/) { i = 3; m = address(W[2]) }
        if (d != "root") n = 0
        if (open && d !~ /^(handle|handle_path|route|file_server)$/) { skip = 1; open = 0 }
        show(NR "\t" d "\t" m, i)
    }
    else skip = open
}
function test(text,   i) {
    if (W[1] == "path_regexp") { W[2] = W[n]; n = 2 }
    else if (W[1] == "not" && n > 1) { text = text "not\t"; for (i = 1; i < n; i++) W[i] = W[i + 1]; n--; test(text); return }
    else if (W[1] !~ /^(path|host|file|not)$/) { n = 0; text = text "other"; if (open) { skip = 1; open = 0 }; print text; return }
    show(text W[1], 2)
}
{
    line = $0; sub(/\r$/, "", line); len = length(line); i = 1
    if (mark != "") {
        sub(/^[ \t]+/, "", line)
        if (index(line, mark) != 1) next
        mark = ""; i = len + 1
    }
    if (q == "" && !more) { split("", W); n = 0; w = ""; quoted = 0 }
    more = 0; open = 0
    while (i <= len) {
        c = substr(line, i, 1)
        if (q != "") {
            if (c == "\\" && q == "\"" && substr(line, i + 1, 1) == q) { w = w q; i += 2; continue }
            if (c == q) { W[++n] = w; w = ""; q = ""; quoted = n } else w = w c
            i++; continue
        }
        if (w == "" && (c == "\"" || c == "`")) { q = c; i++; continue }
        if (c ~ /[ \t]/) { if (w != "") { W[++n] = w; w = "" }; i++; continue }
        if (c == "#" && w == "") break
        w = w c; i++
    }
    if (q != "") { w = w " "; next }
    if (w ~ /\\$/) { w = substr(w, 1, length(w) - 1); more = 1 }
    if (w != "") { W[++n] = w; w = "" }
    if (more) next
    if (n > quoted && W[n] == "{") { open = 1; n-- }
    if (n > 1 && W[n] ~ /^<<[A-Za-z0-9_-]+$/) { mark = substr(W[n], 3); n-- }
    if (n > 0 || open) put()
}
END {
    if (depth != bare || skip || q != "" || mark != "") bad = 3
    while (depth-- > 0) print NR "\t}"
    exit bad + 0
}
'

disk_file() {
    # $1 root directory of a program, $2 path as the program sees it: a file to read, and not one of the kernel, which
    # can be without an end.
    if ! real_path "$1" "$2" || [ ! -f "$1$rp_path" ] || [ ! -r "$1$rp_path" ]; then return 1; fi
    case "$rp_path" in /dev/*|/proc/*|/sys/*) return 1 ;; esac
}

ws_name=""; ws_run=""
web_read() {
    # $1 file, $2 awk program. The time that awk takes grows with the square of the length of a line.
    # shellcheck disable=SC2086
    $ws_run head -c "$CRED_MAX" "$1" 2>/dev/null |
        awk -v SQ="'" 'length($0) > 20000 { long = 1; $0 = "" } END { if (long) exit 4 }'"$2" 2>/dev/null
}

web_files() {
    # $1 awk program, $2 root directory of the web server, $3 main file, $4 directory of relative includes, which is
    # that of the file itself without one: the main file and every file it includes.
    wf_what="the settings of $ws_name in $3"
    if ! disk_file "$2" "$3"; then unread "$wf_what" "${rp_odd:-no such file}"; return 0; fi
    wf_todo="$3"; wf_seen="|"; wf_n=0
    # Lines are taken apart without expanding the patterns in them, which are about the files of the web server.
    wf_ifs="$IFS"; IFS="$NL"; set -f
    while [ -n "$wf_todo" ]; do
        wf_next=""
        for wf_f in $wf_todo; do
            case "$wf_seen" in *"|$wf_f|"*) continue ;; esac
            if ! disk_file "$2" "$wf_f"; then
                if [ -n "$rp_odd" ]; then unread "$wf_what" "$rp_odd"; fi
                continue
            fi
            if late "$wf_what"; then break 2; fi
            if [ "$wf_n" -eq 300 ]; then unread "$wf_what" "more than 300 files"; break 2; fi
            wf_seen="$wf_seen$wf_f|"; wf_n=$((wf_n + 1))
            wf_out=$(web_read "$2$rp_path" "$1") || case "$?" in
                4) unread "the settings of $ws_name in $wf_f" "a line is too long" ;;
                *) unread "the settings of $ws_name in $wf_f" "its blocks do not match" ;;
            esac
            only_root || :
            printf 'conf|%s|%s|%s|%s\n%s\n' "$wf_f" "$rp_path" "$rp_uid" "$rp_by" "$wf_out"
            for wf_i in $wf_out; do
                wf_i="${wf_i#*"$TAB"}"
                case "$wf_i" in
                    include"$TAB"*|includeoptional"$TAB"*|import"$TAB"*) wf_i="${wf_i#*"$TAB"}"; wf_i="${wf_i%%"$TAB"*}" ;;
                    alias"$TAB"*|documentroot"$TAB"*|root"$TAB"*)
                        if late "$wf_what"; then break 3; fi
                        while :; do case "$wf_i" in *"$TAB"*) wf_i="${wf_i#*"$TAB"}" ;; *) break ;; esac; done
                        if real_path "$2" "$wf_i" && [ "$rp_path" != "${wf_i%/}" ]; then printf 'link|%s|%s\n' "${wf_i%/}" "$rp_path"; fi
                        continue ;;
                    *) continue ;;
                esac
                if late "$wf_what"; then break 3; fi
                case "$wf_i" in /*) ;; *) wf_i="${4:-${wf_f%/*}}/$wf_i" ;; esac
                # The directory of the files can be a link.
                wf_from="$2"; wf_to=""; wf_g="$2$wf_i"
                if real_path "$2" "${wf_i%/*}"; then wf_from="$2$rp_path"; wf_to="${wf_i%/*}"; wf_g="$wf_from/${wf_i##*/}"; fi
                case "$wf_g" in
                    # shellcheck disable=SC2016,SC2086
                    *[*?[]*) wf_g=$({ $ws_run sh -c 'IFS=; for f in $1; do printf "%s\n" "$f"; done' sh "$wf_g" | head -n 301; } 2>/dev/null) ;;
                esac
                for wf_g in $wf_g; do wf_next="$wf_next$NL$wf_to${wf_g#"$wf_from"}"; done
            done
        done
        wf_todo="$wf_next"
    done
    IFS="$wf_ifs"; set +f
}

web_programs() {
    # $1 root directory of the web server, $2 its kind, $3 its settings: the web shops and the libraries of PHP in the
    # directories of its websites, with the directories into which a shop lets others put files.
    wg_seen="|"; wg_below="|"
    wg_dirs=$(printf '%s\n' "$3" | awk -F'\t' '
        $2 == "set" && NF == 4 { from[++v] = $3; to[v] = $4 }
        $2 == "define" && NF == 4 { from[++v] = "${" $3 "}"; to[v] = $4 }
        $2 ~ /^(root|alias|documentroot)$/ { dir[++n] = $NF }
        END {
            for (i = 1; i <= n; i++) {
                for (j = 1; j <= v; j++) if (at = index(dir[i], from[j])) dir[++n] = substr(dir[i], 1, at - 1) to[j] substr(dir[i], at + length(from[j]))
                if (n > 1000) exit
                if (dir[i] ~ /^\// && dir[i] !~ /[$%{]/ && !(dir[i] in had)) { had[dir[i]]; print dir[i] }
            }
        }' | head -n 100)
    wg_ifs="$IFS"; IFS="$NL"; set -f
    for wg_dir in $wg_dirs; do
        if late "the programs of the websites"; then break; fi
        wg_dir="${wg_dir%/}"
        if ! real_path "$1" "$wg_dir" || [ ! -d "$1$rp_path" ]; then continue; fi
        wg_base="$rp_path"
        case "$wg_dir$wg_base" in *"|"*|*[[:cntrl:]]*) continue ;; esac
        if [ "$wg_base" != "$wg_dir" ]; then printf 'link|%s|%s\n' "$wg_dir" "$wg_base"; fi
        # The files that a website hands out are often in a directory of the program.
        for wg_dir in "$wg_base" "${wg_base%/*}"; do
            case "$wg_seen" in *"|$wg_dir|"*) continue ;; esac
            if [ -z "$wg_dir" ]; then continue; fi
            wg_seen="$wg_seen$wg_dir|"
            web_program "$1" "$2" "$wg_dir"
        done
    done
    IFS="$wg_ifs"; set +f
}

web_program() {
    # $1 root directory of the web server, $2 its kind, $3 directory without links.
    wg_file="$3/composer.lock"; wg_out=""
    if disk_file "$1" "$wg_file"; then
        # Composer writes each package with its name and version on lines of their own.
        wg_out=$(web_read "$1$rp_path" '
            /^    "packages": \[/ { on = 1 }
            /^    "packages-dev": \[/ { on = 0; whole = 1 }
            on && match($0, /^            "(name|version)": "[^"]*"/) {
                split($0, part, "\"")
                if (part[2] == "name") name = part[4]
                else if (name ~ /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/ && part[4] ~ /^v?[0-9][0-9A-Za-z.+-]*$/ && ++n <= 3000) print name "|" part[4]
            }
            END { if (!whole) exit 3 }') || unread "the packages in $wg_file" "its end is missing"
    elif wg_file="$3/composer.json"; disk_file "$1" "$wg_file"; then
        wg_out=$(web_read "$1$rp_path" '
            match($0, /"magento\/product-(community|enterprise)-edition"[ \t]*:[ \t]*"[0-9][0-9A-Za-z.-]*"/) {
                split(substr($0, RSTART, RLENGTH), part, "\""); print part[2] "|" part[4]
            }') || wg_out=""
    fi
    for wg_out in $wg_out; do printf 'package|%s|%s\n' "$wg_out" "$wg_file"; done
    wg_puts=""
    if disk_file "$1" "$3/vendor/magento/framework/registration.php"; then
        wg_puts="pub/media|Magento${NL}var|Magento"
        # Patches of Adobe leave the version as it is. This is code that they bring along.
        for wg_file in "CVE-2026-75650|module-email/Model/AbstractTemplate.php|function setTemplateStyles" "CVE-2026-48356|module-store/etc/config.xml|<xht>xht</xht>"; do
            wg_hole="${wg_file%%|*}"; wg_file="${wg_file#*|}"
            if disk_file "$1" "$3/vendor/magento/${wg_file%%|*}" && grep -qF "${wg_file#*|}" "$1$rp_path" 2>/dev/null; then printf 'patched|%s|%s\n' "$wg_hole" "$3"; fi
        done
    fi
    if disk_file "$1" "$3/wp-includes/version.php"; then
        wg_puts="wp-content/uploads|WordPress"
        wg_file="$3/wp-content/plugins/woocommerce/woocommerce.php"
        if disk_file "$1" "$wg_file"; then
            web_program_version woocommerce/woocommerce "$1$rp_path" "$wg_file" '^[ \t*]*Version:[ \t]*'
        fi
    fi
    if disk_file "$1" "$3/config/defines.inc.php"; then
        for wg_file in "$3/src/Core/Version.php" "$3/app/AppKernel.php"; do
            if ! disk_file "$1" "$wg_file"; then continue; fi
            wg_out=$(web_program_version prestashop/prestashop "$1$rp_path" "$wg_file" 'const VERSION = ["'"'"']')
            if [ -n "$wg_out" ]; then printf '%s\n' "$wg_out"; wg_puts="upload|PrestaShop${NL}img|PrestaShop"; break; fi
        done
    fi
    for wg_up in $wg_puts; do
        if ! real_path "$1" "$3/${wg_up%|*}" || [ ! -d "$1$rp_path" ]; then continue; fi
        # What a .htaccess file says decides, so the directory is named after all of them are.
        if [ "$2" != apache ] || web_below "$1" "$3/${wg_up%|*}"; then printf 'upload|%s|%s\n' "$3/${wg_up%|*}" "${wg_up#*|}"; fi
    done
}

web_program_version() {
    # $1 name of the package, $2 file, $3 what to call it, $4 pattern of what stands before the version.
    head -c 65536 "$2" 2>/dev/null | NAME="$1" FILE="$3" BEFORE="$4" awk '
        length($0) < 1000 && match($0, ENVIRON["BEFORE"]) {
            $0 = substr($0, RSTART + RLENGTH)
            if (match($0, /^[0-9][0-9A-Za-z.+-]*/)) { print "package|" ENVIRON["NAME"] "|" substr($0, 1, RLENGTH) "|" ENVIRON["FILE"]; exit }
        }'
}

web_below() {
    # $1 root directory of the web server, $2 directory: prints the .htaccess files that apply to it. Fails when one
    # cannot be read.
    wb_rest="${2#/}/"; wb_dir=""
    while :; do
        case "$wg_below" in
            *"|$wb_dir|"*) ;;
            *)
                if disk_file "$1" "$wb_dir/.htaccess"; then
                    wb_out=$(web_read "$1$rp_path" "$WEB_AWK_APACHE") || return 1
                    printf 'below|%s\n%s\n' "$wb_dir/.htaccess" "$wb_out"
                elif [ -L "$1$wb_dir/.htaccess" ] || [ -e "$1$wb_dir/.htaccess" ]; then
                    return 1
                fi
                wg_below="$wg_below$wb_dir|" ;;
        esac
        if [ -z "$wb_rest" ]; then return 0; fi
        wb_dir="$wb_dir/${wb_rest%%/*}"; wb_rest="${wb_rest#*/}"
    done
}

of_image() {
    # After only_root for a program in the container of process $1: whether nobody in there can change it though it does
    # not belong to root. The program of the official image of Caddy belongs to 1001, which is no account in there. A
    # file of the host can have the device number of the image, so what is mounted tells them apart.
    case "$rp_up|${rp_stat%%|*}" in "root|"[0-7][0145][0145]) ;; *) return 1 ;; esac
    case "$rp_path" in *[!A-Za-z0-9._/-]*) return 1 ;; esac
    awk -v file="$rp_path/" '$5 == "/" { top = 1; next } index(file, $5 "/") == 1 { top = 0; exit } END { exit top ? 0 : 1 }' "/proc/$1/mountinfo" 2>/dev/null || return 1
    oi_uid="$rp_uid"
    disk_file "/proc/$1/root" /etc/passwd || return 1
    web_read "/proc/$1/root$rp_path" 'BEGIN { FS = ":" } $3 == '"$oi_uid"' { known = 1 } END { exit known }' || return 1
    oi_ns=$(readlink "/proc/$1/ns/pid" 2>/dev/null) || return 1
    for oi_pid in $(grep -lE "^Uid:.*$TAB$oi_uid($TAB|\$)" /proc/[0-9]*/status 2>/dev/null); do
        if [ "$(readlink "${oi_pid%/status}/ns/pid" 2>/dev/null)" = "$oi_ns" ]; then return 1; fi
    done
}

web_pids() {
    # $1 name of a program: the processes that run it. Not every host has pgrep.
    for wp_file in $(grep -lx "$1" /proc/[0-9]*/comm 2>/dev/null); do
        wp_file="${wp_file%/comm}"
        echo "${wp_file##*/}"
    done
}

# emit_websites APP_FILES: the configuration of the running web servers, and the .htaccess files that apply to the
# files of the app_files section.
emit_websites() {
    if ! is_root; then
        for ws_name in nginx apache2 httpd caddy; do
            if [ -n "$(web_pids "$ws_name")" ]; then unread "the settings of $ws_name" "permission denied"; fi
        done
        return 0
    fi
    ws_gone="$GONE_DRIVES"; ws_apache=""
    # The words are apart also where only the end of a line ends one.
    if timeout 5 true >/dev/null 2>&1; then ws_run="timeout${NL}5"; fi
    time_for 15
    for ws_name in nginx apache2 httpd caddy; do
        for ws_pid in $(web_pids "$ws_name"); do
            if late "the settings of $ws_name"; then break; fi
            # The workers are children of the process that read the configuration.
            ws_who=$(awk '$1 == "PPid:" { up = $2 } $1 == "Uid:" { uid = $2 + $3 } END { print up "|" uid }' "/proc/$ws_pid/status" 2>/dev/null) || continue
            if [ "$(cat "/proc/${ws_who%|*}/comm" 2>/dev/null)" = "$ws_name" ]; then continue; fi
            ws_exe=$(readlink "/proc/$ws_pid/exe" 2>/dev/null) || continue
            ws_exe="${ws_exe% (deleted)}"
            ws_id="-"; ws_pre=""
            # Some containers have the processes of the host in sight, but each begins at a directory of its own.
            # shellcheck disable=SC3013
            if [ ! "/proc/$ws_pid/root" -ef /proc/1/root ]; then
                # Below user.slice, accounts can call a group of their processes what they like.
                ws_id=$(grep -v '/user\.slice/' "/proc/$ws_pid/cgroup" 2>/dev/null | sed -n 's/^.*[^0-9a-f]\([0-9a-f]\{64\}\)[^0-9a-f]*.*$/\1/p' | head -n 1)
                if [ -z "$ws_id" ]; then ws_id="?"; fi
                ws_pre="/proc/$ws_pid/root"
            fi
            GONE_DRIVES="$ws_gone"
            if [ -n "$ws_pre" ]; then GONE_DRIVES="|$(gone_drives "$ws_pre" "/proc/$ws_pid/mounts")"; fi
            ws_args=$(tr '\000' ' ' < "/proc/$ws_pid/cmdline" 2>/dev/null) || ws_args=""
            case "$ws_name" in
                nginx)
                    ws_kind=nginx; ws_awk="$WEB_AWK_NGINX"
                    ws_conf=$(printf '%s\n' "$ws_args" | sed -n 's/.* -c *\([^ ;]*\).*/\1/p')
                    if [ -z "$ws_conf" ]; then
                        ws_conf=/etc/nginx/nginx.conf
                        if disk_file "$ws_pre" "${ws_exe%/sbin/nginx}/conf/nginx.conf"; then ws_conf="${ws_exe%/sbin/nginx}/conf/nginx.conf"; fi
                    fi
                    ws_dir="${ws_conf%/*}" ;;
                caddy)
                    ws_kind=caddy; ws_awk="$WEB_AWK_CADDY"; ws_dir=""
                    ws_conf=$(printf '%s\n' "$ws_args" | sed -n 's/.* --*config[ =]\([^ ]*\).*/\1/p')
                    case "$ws_conf" in
                        *.json) unread "the settings of caddy" "only a Caddyfile is read"; continue ;;
                        /*) ;;
                        *) ws_conf="$(readlink "/proc/$ws_pid/cwd" 2>/dev/null)/${ws_conf:-Caddyfile}" ;;
                    esac ;;
                *)
                    ws_kind=apache; ws_awk="$WEB_AWK_APACHE"; ws_apache=1
                    ws_conf=$(printf '%s\n' "$ws_args" | sed -n 's/.* -f *\([^ ;]*\).*/\1/p')
                    if [ -z "$ws_conf" ]; then
                        ws_conf=/etc/httpd/conf/httpd.conf
                        for ws_d in /etc/apache2/apache2.conf /usr/local/apache2/conf/httpd.conf; do
                            if disk_file "$ws_pre" "$ws_d"; then ws_conf="$ws_d"; fi
                        done
                    fi
                    ws_dir=""
                    if disk_file "$ws_pre" "$ws_conf"; then
                        ws_dir=$(web_read "$ws_pre$rp_path" 'tolower($1) == "serverroot" { gsub(/"/, "", $2); print $2; exit }') || ws_dir=""
                    fi
                    if [ -z "$ws_dir" ]; then ws_dir="${ws_conf%/*}"; fi ;;
            esac
            # The arguments and the directories are what the account of the process made them.
            case "$ws_exe$ws_conf" in *"|"*|*[[:cntrl:]]*) unread "the settings of $ws_name" "a path with unusual characters"; continue ;; esac
            if [ "$ws_id" = "?" ]; then printf 'server|%s|%s|%s|?|-\n' "$ws_kind" "$ws_exe" "$ws_conf"; continue; fi
            # Root can run the program when nobody else can change it, nor chose the settings that it was started with.
            ws_by=-
            if real_path "$ws_pre" "$ws_exe" && { only_root || { [ -n "$ws_pre" ] && of_image "$ws_pid"; }; }; then
                if [ "${ws_who#*|}" = 0 ] || { real_path "$ws_pre" "$ws_conf" && only_root; }; then ws_by=root; fi
            fi
            printf 'server|%s|%s|%s|%s|%s\n' "$ws_kind" "$ws_exe" "$ws_conf" "$ws_id" "$ws_by"
            ws_out=$(web_files "$ws_awk" "$ws_pre" "$ws_conf" "$ws_dir")
            printf '%s\n' "$ws_out"
            web_programs "$ws_pre" "$ws_kind" "$ws_out"
        done
    done
    GONE_DRIVES="$ws_gone"
    if [ -n "$ws_apache" ]; then
        printf '%s\n' "$1" | awk -F'|' '$1 == "file" || $1 == "link" { sub(/\/[^\/]*$/, "", $2); print $2 }' | while IFS= read -r ws_d; do
            while [ -n "$ws_d" ]; do printf '%s\n' "$ws_d/.htaccess"; ws_d="${ws_d%/*}"; done
        done | sort -u | while IFS= read -r ws_f; do
            if disk_file "" "$ws_f"; then
                if late "the .htaccess files"; then break; fi
                printf 'htaccess|%s\n' "$ws_f"
                web_read "$rp_path" "$WEB_AWK_APACHE" || true
            fi
        done
    fi
    return 0
}
# <<< application files, programs and websites

# >>> live system sections

# emit_command LABEL COMMAND...: the output of a read-only command under a "[LABEL]" header, or an
# "unread|LABEL|reason" line when it fails.
emit_command() {
    ec_label="$1"
    shift
    if ec_out=$("$@" 2>/dev/null </dev/null); then
        printf '[%s]\n%s\n' "$ec_label" "$ec_out"
        return 0
    fi
    ec_err=$( { "$@" 2>&1 >/dev/null </dev/null || true; } | awk 'NF { print substr($0, 1, 160); exit }')
    printf 'unread|%s|%s\n' "$ec_label" "${ec_err:-no output}"
}

emit_sockets() {
    for so_cmd in "ss -tulnp" "ss -tuln" "netstat -tulnpW" "netstat -tulnp" "netstat -an"; do
        command -v "${so_cmd%% *}" >/dev/null 2>&1 || continue
        so_out=$($so_cmd 2>/dev/null </dev/null) || continue
        case "$so_out" in
            *Netid*|*Proto*)
                printf '%s\n' "$so_out"
                return 0
                ;;
        esac
    done
    return 0
}

# program_of PID EXE: the script, archive or class that a runtime such as Java runs, which names the service better
# than the runtime does. The other arguments may hold passwords and are not printed.
program_of() {
    case "$2" in
        java*|node*|bun*|deno*|python*|php*|perl*) ;;
        *) return 0 ;;
    esac
    po_program=$(tr '\n\000' ' \n' <"/proc/$1/cmdline" 2>/dev/null | awk -v exe="$2" '
        NR == 1 { next }
        skip { skip = 0; next }
        named { print; exit }
        $0 == "-jar" || $0 == "-m" || $0 == "--module" { named = 1; next }
        exe ~ /^java/ && /^(-cp|-classpath|--class-path|-p|--module-path|--upgrade-module-path|--add-modules|--limit-modules|--add-opens|--add-exports|--add-reads|--patch-module)$/ { skip = 1; next }
        exe ~ /^(node|bun|deno)/ && /^(-r|--require|--import|--loader|-C|--conditions)$/ { skip = 1; next }
        exe ~ /^python/ && /^-[WX]$/ || exe ~ /^php/ && /^-[cdStz]$/ || exe ~ /^perl/ && /^-I$/ { skip = 1; next }
        /^(-c|-e|--eval|-p|--print|-r|@.*)$/ { exit }
        /^-/ { next }
        { print; exit }' || true)
    case "$po_program" in
        *[!A-Za-z0-9_@.+/-]*) return 0 ;;
        ""|/*) ;;
        *) [ -e "/proc/$1/cwd/$po_program" ] && po_program="$(readlink "/proc/$1/cwd" 2>/dev/null || true)/$po_program" ;;
    esac
    printf '%s' "$po_program"
}

# emit_services SOCKETS: the systemd unit and program of every process that listens, and the units
# systemd itself listens for.
emit_services() {
    if [ -d /run/systemd/system ]; then
        echo "init=systemd"
    elif [ -d /run/openrc ]; then
        echo "init=openrc"
    fi
    es_tools=""
    for es_tool in sudo nft iptables docker podman; do
        command -v "$es_tool" >/dev/null 2>&1 && es_tools="${es_tools},${es_tool}"
    done
    if docker compose version >/dev/null 2>&1 </dev/null; then
        es_tools="${es_tools},compose"
    elif docker-compose version --short 2>/dev/null </dev/null | grep -Eq '^v?[2-9]'; then
        es_tools="${es_tools},docker-compose" # version 1 fails on containers of current versions of Docker
    fi
    printf 'tools=%s\n' "${es_tools#,}"
    printf '%s\n' "$1" | awk '
        {
            line = $0
            while (match(line, /pid=[0-9]+/)) {
                pid = substr(line, RSTART + 4, RLENGTH - 4)
                if (!(pid in seen)) { seen[pid] = 1; print pid }
                line = substr(line, RSTART + RLENGTH)
            }
        }' | while IFS= read -r es_pid; do
        [ -r "/proc/${es_pid}/cgroup" ] || continue
        es_unit=$(awk -F/ '{
            for (i = NF; i > 0; i--) if ($i ~ /\.(service|scope|socket)$/ || (length($i) == 64 && $i ~ /^[0-9a-f]+$/)) { print $i; exit }
        }' "/proc/${es_pid}/cgroup" 2>/dev/null || true)
        es_exe=$(readlink "/proc/${es_pid}/exe" 2>/dev/null || true)
        es_exe="${es_exe% (deleted)}"
        printf 'pid=%s unit=%s exe=%s program=%s\n' "$es_pid" "$(word "${es_unit:-none}")" "$(word "${es_exe:-unknown}")" \
            "$(word "$(program_of "$es_pid" "${es_exe##*/}")")"
    done
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl list-sockets --no-legend --no-pager 2>/dev/null </dev/null | awk '
            $1 ~ /:[0-9]+$/ && $2 ~ /\.socket$/ { printf "listen=%s unit=%s activates=%s\n", $1, $2, $3 }' || true
    fi
    for es_file in \
        /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf /www/server/redis/redis.conf \
        /etc/postgresql/*/*/postgresql.conf /var/lib/pgsql/data/postgresql.conf /var/lib/pgsql/*/data/postgresql.conf \
        /etc/mysql/mariadb.conf.d /etc/mysql/mysql.conf.d /etc/mysql/conf.d /etc/my.cnf.d /etc/my.cnf \
        /etc/mongod.conf /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/grafana/grafana.ini \
        /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/snippets /etc/nginx/sites-enabled /usr/local/bin/docker-compose \
        /etc/systemd/system/kyuu-undo-*.service
    do
        [ -e "$es_file" ] && printf 'path=%s\n' "$es_file"
    done
    # Redis settings that decide who may connect. The password itself is not printed.
    for es_file in /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf /www/server/redis/redis.conf; do
        [ -r "$es_file" ] || continue
        awk -v f="$es_file" '
            { k = tolower($1) }
            k == "requirepass" && $2 != "" && $2 != "\"\"" { auth = "yes" }
            k == "aclfile" { auth = "yes" }
            k == "protected-mode" { pm = tolower($2) }
            k == "bind" { b = $2; for (i = 3; i <= NF; i++) b = b "," $i }
            k == "port" { port = $2 }
            END { printf "redis_conf=%s auth=%s protected_mode=%s port=%s bind=%s\n", f, (auth ? auth : "no"), (pm ? pm : "yes"), (port ? port : "6379"), b }
        ' "$es_file"
    done
    return 0
}

# Packages whose code the processes of each systemd service have loaded: "nginx.service libc6 nginx zlib1g". After an
# update these services run the old version until they start again. Containers bring files of their own.
emit_loaded() {
    [ -d /run/systemd/system ] || return 0
    if ! [ -r /proc/1/maps ]; then
        echo "unread|/proc/*/maps|needs root"
        return 0
    fi
    el_files=$({
        grep -sH '' /proc/[0-9]*/cgroup
        grep -sHE ' ..x. .* /' /proc/[0-9]*/maps
    } | awk '
        {
            split($0, dir, "/")
            pid = dir[3]
            text = substr($0, index($0, ":") + 1)
        }
        dir[4] ~ /^cgroup:/ {
            # Only slices are above a service of the host. Above one of a container is a scope or a directory of its engine.
            if (text !~ /\/((machine|user)\.slice\/|libpod-)/ && match(text, /:(\/[^\/]+\.slice)*\/[^\/]+\.service/)) {
                unit[pid] = substr(text, RSTART, RLENGTH)
                sub(/.*\//, "", unit[pid])
            }
            next
        }
        pid in unit && match(text, / \/.*$/) {
            file = substr(text, RSTART + 1)
            sub(/ \(deleted\)$/, "", file)
            if (!((unit[pid], file) in seen)) {
                seen[unit[pid], file] = 1
                print unit[pid] "\t" file
            }
        }' || true)
    if command -v dpkg-query >/dev/null 2>&1; then
        # A package can list a library under /lib that the kernel shows under /usr/lib.
        {
            printf '%s\n' "$el_files"
            echo "="
            printf '%s\n' "$el_files" | cut -f 2 | sort -u | awk '{ print } sub(/^\/usr/, "") { print }' |
                xargs -d '\n' dpkg-query -S 2>/dev/null || true
        } | awk -F '\t' '
            $0 == "=" { owners = 1; next }
            !owners { sub(/^\/usr/, "", $2); n++; unit[n] = $1; file[n] = $2; next }
            match($0, /: \//) {
                path = substr($0, RSTART + 2)
                sub(/^\/usr/, "", path)
                owner[path] = substr($0, 1, RSTART - 1)
                sub(/:.*/, "", owner[path])
            }
            END { for (i = 1; i <= n; i++) if (file[i] in owner) print unit[i], owner[file[i]] }'
    elif command -v rpm >/dev/null 2>&1; then
        printf '%s\n' "$el_files" | cut -f 1 | sort -u | while IFS= read -r el_unit; do
            printf '%s\n' "$el_files" | awk -F '\t' -v u="$el_unit" '$1 == u { print $2 }' |
                xargs -d '\n' rpm -qf --qf '%{NAME}\n' 2>/dev/null | awk -v u="$el_unit" 'NF == 1 { print u, $1 }' || true
        done
    fi | sort -u | awk '
        $1 != unit { if (unit != "") print line; unit = $1; line = $1 }
        { line = line " " $2 }
        END { if (unit != "") print line }'
}

# Newer versions that the package sources offer, by the lists the host has: "offer<TAB>nginx<TAB>1.22.1-9+deb12u3<TAB>"
# with the version of the source package when it has another. "lists" is when they were fetched. "locked" is what dnf
# leaves alone.
emit_updates() {
    if command -v apt-cache >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
        echo "lists=$(stat -c %Y /var/lib/apt/lists/partial 2>/dev/null || echo 0)"
        # Without these options apt-cache of root writes a cache.
        eu_cache="-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache="
        # shellcheck disable=SC2016,SC2086
        eu_newer=$(dpkg-query -W -f '${Package}\n' | sort -u | xargs apt-cache $eu_cache policy 2>/dev/null | awk '
            /^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1) }
            $1 == "Installed:" { have = $2 }
            $1 == "Candidate:" && have != "(none)" && $2 != "(none)" && $2 != have { print pkg "=" $2 }' || true)
        if [ -n "$eu_newer" ]; then
            # shellcheck disable=SC2086
            printf '%s\n' "$eu_newer" | xargs apt-cache $eu_cache show 2>/dev/null | awk '
                function flush() { if (pkg != "") printf "offer\t%s\t%s\t%s\n", pkg, ver, src; pkg = ver = src = "" }
                $1 == "Package:" { flush(); pkg = $2 }
                $1 == "Version:" { ver = $2 }
                $1 == "Source:" { src = $3; gsub(/[()]/, "", src) }
                END { flush() }' | sort -u || true
        fi
    fi
    sed -n 's/^[[:space:]]*\([^#[:space:]!][^[:space:]]*\).*/locked\t\1/p' /etc/dnf/plugins/versionlock.list 2>/dev/null || true
    sed -n 's/^[[:space:]]*name[[:space:]]*=[[:space:]]*"\([^"]*\)".*/locked\t\1/p' /etc/dnf/versionlock.toml 2>/dev/null || true # dnf5
    sed -n 's/^[[:space:]]*exclude\(pkgs\)\{0,1\}[[:space:]]*=//p' /etc/dnf/dnf.conf 2>/dev/null |
        tr ', ' '\n\n' | sed -n 's/^..*/locked\t&/p' || true
}

# Address sets of block lists can hold many thousand entries; the first ones are enough to show what
# a set is for.
shorten_address_sets() {
    awk '
        /^[[:space:]]*(set|map|chain|table)[[:space:]]/ { addr = 0 }
        /^[[:space:]]*type (ipv4_addr|ipv6_addr|inet_service)?/ && /ipv[46]_addr/ { addr = 1 }
        /elements = \{/ { inside = 1; n = 0 }
        {
            closing = inside && /\}/
            if (inside && addr && ++n > 20 && !closing) next
            print
            if (closing) inside = 0
        }'
}

# rules_of COMMAND TABLE prints what COMMAND -t TABLE -S does. To list the rules, iptables 1.8.5 of Red Hat 8 adds the
# chains that the table lacks. Saving them changes nothing.
rules_of() {
    ro_saved=$("$1-save" -t "$2") || return 1
    case "$ro_saved" in
        *" is incompatible, "*)
            # Rules that only nft reads.
            command -v nft >/dev/null 2>&1 || { printf '%s\n' "$ro_saved" >&2; return 1; }
            ;;
    esac
    printf '%s\n' "$ro_saved" | awk '
        /^:/ { print ($2 == "-" ? "-N " substr($1, 2) : "-P " substr($1, 2) " " $2) }
        /^-A /'
}

emit_iptables_tables() {
    # $1 command, $2 list of tables that exist. Reading a missing table makes the kernel create it.
    for it_table in $2; do
        if [ "$it_table" = "filter" ]; then
            emit_command "$1 -S" rules_of "$1" "$it_table"
        else
            emit_command "$1 -t $it_table -S" rules_of "$1" "$it_table"
        fi
    done
}

emit_firewall() {
    # Comments, the text of log lines and what a rule looks for in the traffic can be anything.
    ef_all=$(emit_firewall_tools | sed -E \
        -e '/^\[ufw /,/^\[/s/[[:space:]]+# .*//' \
        -e 's/(--(comment|log-prefix|nflog-prefix|string|hex-string)) ("([^"\\]|\\.)*"|[^ ]+)/\1 "..."/g' \
        -e 's/((comment|prefix)[ =])"[^"]*"/\1"..."/g')
    printf '%s\n' "${ef_all:-[none]}"
}

emit_firewall_tools() {
    if command -v ufw >/dev/null 2>&1; then
        emit_command "ufw status verbose" ufw status verbose
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 </dev/null; then
        emit_command "firewall-cmd --list-all-zones" firewall-cmd --list-all-zones
    fi
    ef_nft=""
    if command -v nft >/dev/null 2>&1; then
        ef_nft=$(emit_command "nft list ruleset" nft list ruleset | shorten_address_sets)
        printf '%s\n' "$ef_nft"
    fi
    # iptables prints the matches nft shows as "xt match" only.
    for ef_cmd in iptables ip6tables; do
        command -v "$ef_cmd" >/dev/null 2>&1 || continue
        ef_fam=ip
        ef_names=/proc/net/ip_tables_names
        if [ "$ef_cmd" = "ip6tables" ]; then
            ef_fam=ip6
            ef_names=/proc/net/ip6_tables_names
        fi
        case "$("$ef_cmd" -V 2>/dev/null </dev/null || true)" in
            *nf_tables*)
                if command -v nft >/dev/null 2>&1; then
                    ef_tables=$(printf '%s\n' "$ef_nft" | awk -v fam="$ef_fam" '$1 == "table" && $2 == fam && $3 ~ /^(filter|nat|raw|mangle)$/ { print $3 }')
                else
                    ef_tables="filter nat"
                fi
                emit_iptables_tables "$ef_cmd" "$ef_tables"
                if [ -r "$ef_names" ] && command -v "${ef_cmd}-legacy" >/dev/null 2>&1; then
                    emit_iptables_tables "${ef_cmd}-legacy" "$(cat "$ef_names" 2>/dev/null || true)"
                fi
                ;;
            *)
                if [ -r "$ef_names" ]; then
                    emit_iptables_tables "$ef_cmd" "$(cat "$ef_names" 2>/dev/null || true)"
                elif [ -e "$ef_names" ] && [ "$ef_cmd" = "iptables" ] && [ -z "$ef_nft" ]; then
                    # Without the file, there are no tables, and to list them loads the module that has them.
                    emit_command "iptables -S" iptables -S
                fi
                ;;
        esac
    done
    return 0
}

# emit_network: addresses, default routes, and which clients are connected to a listening port now.
emit_network() {
    if command -v ip >/dev/null 2>&1; then
        emit_command "ip -o addr show" ip -o addr show
        emit_command "ip route show default" ip route show default
        emit_command "ip -6 route show default" ip -6 route show default
    fi
    if [ -n "${SSH_CONNECTION:-}" ]; then
        printf '[login]\n%s\n' "$(printf '%s' "$SSH_CONNECTION" | awk '{ print $3 }')"
    fi
    if command -v ss >/dev/null 2>&1; then
        echo "[established]"
        ss -tnH state established 2>/dev/null </dev/null | awk '
            NF >= 4 {
                peer = $4
                sub(/:[0-9]+$/, "", peer)
                key = $3 " " peer
                if (!(key in seen) && ++n <= 400) { seen[key] = 1; print key }
            }' || true
    fi
    return 0
}

# emit_sshd: the settings sshd applies, from sshd -T. Match blocks are counted only.
# OpenSSH 10.6 prints the names of the settings as PasswordAuthentication, older ones in lower case.
emit_sshd() {
    es_bin=$(command -v sshd 2>/dev/null || true)
    [ -n "$es_bin" ] || return 0
    es_out=$(emit_command "sshd -T" "$es_bin" -T)
    case "$es_out" in
        unread*) printf '%s\n' "$es_out" ;;
        *)
            printf '%s\n' "$es_out" | awk '
                /^\[/ { print; next }
                { $1 = tolower($1) }
                $1 ~ /^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|pubkeyauthentication|authenticationmethods|permitemptypasswords|usepam|allowusers|allowgroups|denyusers|denygroups|authorizedkeysfile|maxauthtries)$/ { print }'
            ;;
    esac
    # The first value counts: files in sshd_config.d override sshd_config where Include comes before its settings.
    # Match blocks count in those files too, wherever the Include is. match_open counts the lines in them that can let
    # a password in again, and the files that nobody reads here.
    if [ -r /etc/ssh/sshd_config ]; then
        for es_file in /etc/ssh/sshd_config.d/*.conf; do
            [ -r "$es_file" ] && { echo "@file"; cat "$es_file"; echo; }
        done | awk -v main=/etc/ssh/sshd_config '
            function line(   key, i) {
                gsub(/[="]/, " "); key = tolower($1)
                if (key == "@file") inside = 0
                else if (key == "match") { inside = 1; blocks++ }
                else if (inside && key == "authenticationmethods") {
                    # "publickey" and "publickey,password" ask for a key.
                    for (i = 2; i <= NF && $i !~ /^#/; i++) if (tolower($i) !~ /publickey/) { open++; break }
                }
                else if (inside && key ~ /^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|skeyauthentication|permitemptypasswords|include)$/ && tolower($2) != "no") open++
                return key
            }
            # A file in sshd_config.d can include more files. Those of Red Hat include a list of ciphers.
            { if (line() == "include" && !inside && $2 !~ /^\/etc\/crypto-policies\//) open++ }
            END {
                dir = blocks; dir_open = open; blocks = open = inside = 0
                while ((getline < main) > 0) {
                    key = line()
                    if (key ~ /^(password|kbdinteractive|challengeresponse)authentication$/) set = 1
                    if (key != "include") continue
                    for (i = 2; i <= NF && $i !~ /^#/; i++) {
                        if ($i ~ /sshd_config\.d/) { used = 1; if (!set) inc = 1 }
                        if ($i !~ /sshd_config\.d\/[^\/]*\.conf$/) open++
                    }
                }
                if (used) { blocks += dir; open += dir_open }
                printf "include_dir=%s\nmatch_blocks=%d\nmatch_open=%d\n", (inc ? "yes" : "no"), blocks, open
            }'
    fi
    return 0
}

# The hosts and paths of a Traefik rule. It can ask for a header or a query with a password too.
AWK_TRAEFIK_RULE='
function rule(s,   out, part) {
    while (match(s, /(Host|Path|PathPrefix)\(`[^`"\\]*`(, *`[^`"\\]*`)*\)/)) {
        part = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        if (part ~ /^Host/ || !random(part)) out = out (out == "" ? "" : " && ") part
    }
    return out
}
'

# emit_containers: running Docker and Podman containers. Environment variables and arguments are
# reduced to names, except for empty values, a few settings that hold no secrets, and whether the key
# of LiteLLM is the example that everybody knows.
emit_containers() {
    ct_main='{"Engine":"ENGINE","Id":{{json .ID}},"Name":{{json .Name}},"Config":{"User":{{json .Config.User}},"Image":{{json .Config.Image}}},"HostConfig":{"Privileged":{{json .HostConfig.Privileged}},"NetworkMode":{{json .HostConfig.NetworkMode}},"PidMode":{{json .HostConfig.PidMode}},"CapAdd":{{json .HostConfig.CapAdd}},"AutoRemove":{{json .HostConfig.AutoRemove}},"RestartPolicy":{"Name":{{json .HostConfig.RestartPolicy.Name}}}},"Mounts":{{json .Mounts}},"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}},"Addresses":[{{range .NetworkSettings.Networks}}"{{.IPAddress}}",{{end}}""]}}'
    ct_some=""
    ct_more='{{$id := .ID}}{{range .Config.Env}}env {{$id}} {{.}}{{println}}{{end}}{{range $k, $v := .Config.Labels}}label {{$id}} {{$k}}={{$v}}{{println}}{{end}}{{range .Args}}arg {{$id}} {{json .}}{{println}}{{end}}{{range .HostConfig.SecurityOpt}}opt {{$id}} {{json .}}{{println}}{{end}}'
    for ct_engine in docker podman; do
        command -v "$ct_engine" >/dev/null 2>&1 || continue
        # Asking a stopped Docker starts it through its socket, and asking Podman for the first time
        # creates its storage.
        if [ "$ct_engine" = "docker" ]; then
            ct_alive=dockerd
        else
            ct_alive=conmon
        fi
        if ! pgrep -x "$ct_alive" >/dev/null 2>&1; then
            printf 'engine=%s running=0\n' "$ct_engine"
            continue
        fi
        ct_ids=$("$ct_engine" ps -q --no-trunc 2>/dev/null </dev/null) || {
            ct_err=$( { "$ct_engine" ps -q 2>&1 >/dev/null </dev/null || true; } | awk 'NF { print substr($0, 1, 160); exit }')
            printf 'unread|%s containers|%s\n' "$ct_engine" "${ct_err:-no output}"
            continue
        }
        printf 'engine=%s running=%s\n' "$ct_engine" "$(printf '%s\n' "$ct_ids" | awk 'NF' | wc -l | tr -d ' ')"
        # Every member of a swarm answers on the ports of its services, and no container shows them.
        if [ "$ct_engine" = "docker" ]; then
            docker service ls --format '{{if .Ports}}swarm {{.Name}} {{.Image}} {{.Ports}}{{end}}' 2>/dev/null </dev/null || true
        fi
        [ -n "$ct_ids" ] || continue
        ct_some=1
        # AppArmor and SELinux keep containers from the processes of the host and from its systemd.
        "$ct_engine" info 2>/dev/null </dev/null | awk -v engine="$ct_engine" '
            /^ *(apparmor|selinux)$/ || /(apparmor|selinux)Enabled: true/ { print "confines " engine; exit }' || true
        # shellcheck disable=SC2086
        "$ct_engine" inspect --format "$(printf '%s' "$ct_main" | sed "s/ENGINE/$ct_engine/")" $ct_ids 2>/dev/null </dev/null || true
        # shellcheck disable=SC2086
        "$ct_engine" inspect --format '{{.ID}} {{.State.Pid}} {{if or .HostConfig.Privileged .HostConfig.CapAdd}}more{{else}}usual{{end}} {{.Config.Image}} {{json .Args}}' $ct_ids 2>/dev/null </dev/null | while read -r ct_id ct_pid ct_rights ct_image ct_args; do
            [ -r "/proc/${ct_pid}/status" ] || continue
            # The user the main process runs as now: many images start as root and drop the privilege.
            printf 'uid %s %s\n' "$ct_id" "$(awk '$1 == "Uid:" { print $2 }' "/proc/${ct_pid}/status" 2>/dev/null || true)"
            if [ "$ct_rights" = "more" ]; then emit_container_uses "$ct_id" "$ct_pid"; fi
            emit_container_clients "$ct_id" "$ct_pid"
            if [ "$ct_engine" = "podman" ]; then emit_container_service "$ct_id"; fi
            case "$ct_image" in *litellm*) emit_litellm_key "$ct_id" "$ct_pid" "$ct_args" ;; esac
        done || true
        # shellcheck disable=SC2086
        "$ct_engine" inspect --format "$ct_more" $ct_ids 2>/dev/null </dev/null | awk "$AWK_RANDOM$AWK_TRAEFIK_RULE"'
            BEGIN {
                split("ENABLE_SIGNUP WEBUI_AUTH DEFAULT_USER_ROLE ENABLE_PERSISTENT_CONFIG DANGEROUSLY_OMIT_AUTH POSTGRES_HOST_AUTH_METHOD MYSQL_ALLOW_EMPTY_PASSWORD MARIADB_ALLOW_EMPTY_ROOT_PASSWORD ALLOW_EMPTY_PASSWORD xpack.security.enabled DISABLE_SECURITY_PLUGIN plugins.security.disabled NACOS_AUTH_ENABLE INFLUXDB_HTTP_AUTH_ENABLED ETCD_CLIENT_CERT_AUTH ME_CONFIG_BASICAUTH LANGFLOW_AUTO_LOGIN DISABLE_AUTH GF_AUTH_ANONYMOUS_ENABLED GF_SERVER_HTTP_ADDR POSTGRES_USER MYSQL_USER MARIADB_USER", list, " ")
                for (i in list) plain[list[i]] = 1
                # Values that images, installation guides and sample files use. Only the name of the variable is printed.
                split("admin admin123 changeit changeme change_me change-me dev example guest letmein minioadmin my-secret-pw mysecretpassword mysql pass password password123 postgres rabbitmq redis root rootpassword s3cr3t secret somewordpress test wordpress 123456 12345678 airflow difyai123456 n8n directus nextcloud grafana supersecret your-super-secret-and-long-postgres-password your_password", list, " ")
                for (i in list) known[list[i]] = 1
                # Options that say whether a service asks for a login. Everything else in the arguments can be a password.
                split("--requirepass --auth --auth-file --auth-provider --auth-user --basic-auth --basic_auth --client-cert-auth --credential -c --enable-sasl --gradio-auth --IdentityProvider.token --keyFile --master-key --NotebookApp.password --NotebookApp.token --pass --rpc-secret -S --ServerApp.password --ServerApp.token --user --username --without-password -Y", list, " ")
                for (i in list) option[list[i]] = 1
            }
            $1 == "env" {
                rest = substr($0, length($1 $2) + 3)
                eq = index(rest, "=")
                name = eq ? substr(rest, 1, eq - 1) : ""
                if (name !~ /^[A-Za-z_][A-Za-z0-9_.]*$/ || length(name) > 128) next
                value = substr(rest, eq + 1)
                if ((value in known) && tolower(name) ~ /(password|passwd|pass|pwd|secret)$/) print "known " $2 " " name
                if (name == "LITELLM_MASTER_KEY" && value == "sk-" "1234") value = "default" # in two parts, for programs that look for keys
                else if (value != "" && !(name in plain && value ~ /^[A-Za-z0-9_.-]+$/ && length(value) <= 32 || name == "NEO4J_AUTH" && value == "none")) { print "env " $2 " " name; next }
                print "env " $2 " " name "=" value
                next
            }
            $1 == "label" && $3 ~ /^traefik\.http\.routers\.[A-Za-z0-9_@-]+\.rule=/ { hosts = rule($0); sub(/=.*/, "", $3); print $1, $2, $3 "=" hosts; next }
            $1 == "label" && $3 ~ /^(com\.docker\.compose\.(project|service|project\.config_files|project\.working_dir|project\.environment_file)|io\.podman\.compose\.project|coolify\.[A-Za-z]+|dokploy\.[A-Za-z]+|traefik\.enable|traefik\.http\.routers\.[A-Za-z0-9_@-]+\.entrypoints)=/ { print; next }
            $1 == "opt" { if ($3 ~ /^"?(apparmor[=:]unconfined|label[=:]disable)"?$/) print "opt " $2 " unconfined"; next }
            # A shell takes a whole command as one argument.
            $1 == "arg" {
                gsub(/\\[nrt]|["\047]/, " ")
                for (i = 3; i <= NF; i++) {
                    flag = $i; sub(/=.*/, "", flag); name = tolower(flag)
                    if (flag ~ /^-[A-Za-z]/) flag = substr(flag, 1, 2) # "-cUSER:PASSWORD"
                    else if (flag ~ /requirepass$/) flag = "--requirepass"
                    # An empty value and "none" turn the login of some services off.
                    if (flag in option) print "arg " $2 " " flag ($i == flag "=" ? "=" : $i == "--auth=none" ? "=none" : "")
                    else if ($i == "none" && last == $2 " --auth") print "arg " $2 " --auth=none"
                    # Another setting, a file of settings, or a variable in a command can bring a login too.
                    else if (name == "-f" || $i ~ /^-|=/ && name ~ /acl|auth|cert|conf|cred|file|include|pass|sasl|secret|secur|token|user/ ||
                        $i ~ /[$`]|\.(acl|cfg|cnf|conf|ini|json|properties|toml|xml|ya?ml)$/) print "arg " $2 " ..."
                    last = $2 " " flag
                }
            }' || true
    done
    [ -n "$ct_some" ] || return 0
    # Many programs start as root and do their work as another account.
    {
        grep -EHo '[0-9a-f]{64}' /proc/[0-9]*/cgroup 2>/dev/null || true
        cat /proc/[0-9]*/status 2>/dev/null || true
    } | awk '
        /^\/proc\// { split($0, part, "[/:]"); box[part[3]] = part[5]; next }
        $1 == "Name:" { name = $2 }
        $1 == "Pid:" { id = box[$2] }
        $1 == "Uid:" { uid = $3 }
        $1 == "Gid:" { gid = $3 }
        $1 == "Groups:" && id != "" && uid > 0 {
            list = gid
            for (i = 2; i <= NF; i++) if ($i != gid) list = list "," $i
            line = "user " id " " uid " " list " " name
            if (seen[line]++ == 0) print line
        }'
    return 0
}

# emit_container_uses ID PID: devices that the programs of a container have open, interfaces of its
# own that they made, and "containers" when they run others in namespaces of their own. Taking rights
# away has to leave these to it. Without root, nothing of it can be seen.
emit_container_uses() {
    if [ ! -r "/proc/$2/fd" ]; then
        printf 'uses %s unread\n' "$1"
        return 0
    fi
    cu_pids=$2
    cu_group=$(awk -F: '$2 == "pids" || $1 == "0" { print ($2 == "" ? "" : "/" $2) $3; exit }' "/proc/$2/cgroup" 2>/dev/null || true)
    case "$cu_group" in
        ''|*/) ;;
        *) cu_pids=$(find "/sys/fs/cgroup${cu_group}" -name cgroup.procs -exec cat {} + 2>/dev/null || true) ;;
    esac
    cu_space=$(readlink "/proc/$2/ns/pid" 2>/dev/null || true)
    for cu_pid in ${cu_pids:-$2}; do
        cu_name=$(cat "/proc/${cu_pid}/comm" 2>/dev/null) || continue
        printf 'program %s %s\n' "$(readlink "/proc/${cu_pid}/ns/pid" 2>/dev/null || echo "$cu_space")" "$cu_name"
        ls -l "/proc/${cu_pid}/fd" 2>/dev/null || true
    done | awk -v id="$1" -v space="$cu_space" '
        function uses(what) { if (!(what in seen)) print "uses " id " " what; seen[what] = 1 }
        $1 == "program" {
            if ($2 != space || $3 ~ /^(dockerd|containerd|podman|buildkitd|k3s|k3s-server|kubelet|crio|systemd)$/) uses("containers")
            next
        }
        / -> anon_inode:\[?bpf/ { uses("ebpf") }
        / -> \/dev\// && $NF ~ /^\/dev\/[A-Za-z0-9._\/-]+$/ && $NF !~ /^\/dev\/(null|zero|full|random|urandom|tty|console|ptmx|core|stdin|stdout|stderr|(pts|shm|mqueue|fd)\/.*)$/ { uses($NF) }'
    # Interfaces besides those of Docker and those that every network namespace is born with.
    if [ "$(readlink "/proc/$2/ns/net" 2>/dev/null || true)" != "$(readlink /proc/1/ns/net 2>/dev/null || true)" ]; then
        awk -F: -v id="$1" 'NR > 2 {
            gsub(/ /, "", $1)
            if ($1 !~ /^(lo|eth[0-9]+|tunl0|gre0|gretap0|erspan0|sit0|ip_vti0|ip6_vti0|ip6tnl0|ip6gre0)$/) print "uses " id " net:" $1
        }' "/proc/$2/net/dev" 2>/dev/null || true
    fi
    return 0
}

# emit_container_clients ID PID: the ports on which a container listens, each with the addresses that are connected to it.
# The kernel passes the visitors of a published port on to the container, so the connections of the host do not show them.
emit_container_clients() {
    [ "$(readlink "/proc/$2/ns/net" 2>/dev/null || true)" != "$(readlink /proc/1/ns/net 2>/dev/null || true)" ] || return 0
    cat "/proc/$2/net/tcp" "/proc/$2/net/tcp6" 2>/dev/null | awk -v id="$1" '
        function byte(h) { return index(hex, substr(h, 1, 1)) * 16 + index(hex, substr(h, 2, 1)) - 17 }
        # The kernel prints words of four bytes, back to front.
        function address(h,   i, out) {
            if (length(h) == 8) return byte(substr(h, 7)) "." byte(substr(h, 5)) "." byte(substr(h, 3)) "." byte(h)
            for (i = 1; i < 32; i += 8) out = out (i > 1 ? ":" : "") substr(h, i + 6, 2) substr(h, i + 4, 2) ":" substr(h, i + 2, 2) substr(h, i, 2)
            return out
        }
        BEGIN { hex = "0123456789ABCDEF" }
        split($2, here, ":") != 2 || split($3, peer, ":") != 2 { next }
        $4 == "0A" && !(here[2] in listens) { listens[here[2]] = 1; port[++n] = here[2] }
        $4 == "01" && !seen[here[2], peer[1]]++ && ++count[here[2]] <= 100 { clients[here[2]] = clients[here[2]] " " address(peer[1]) }
        END { for (i = 1; i <= n; i++) print "clients " id " " byte(port[i]) * 256 + byte(substr(port[i], 3)) clients[port[i]] }' || true
}

# emit_container_service ID: the service that makes a container of Podman, and its file.
emit_container_service() {
    cs_unit=$(podman inspect --format '{{index .Config.Labels "PODMAN_SYSTEMD_UNIT"}}' "$1" 2>/dev/null </dev/null || true)
    # Anybody can write such a label into an image. "-Hhost" would send systemctl to another machine.
    case "$cs_unit" in -*|*[!A-Za-z0-9:_.@\\-]*) return 0 ;; *.service) ;; *) return 0 ;; esac
    # The first is the file that a person writes, when the second is made from it.
    cs_file=$(systemctl show -p SourcePath -p FragmentPath "$cs_unit" 2>/dev/null </dev/null | awk '
        sub(/^SourcePath=/, "") { source = $0 }
        sub(/^FragmentPath=/, "") { file = $0 }
        END { print (source != "" ? source : file) }' || true)
    if [ -n "$cs_file" ]; then printf 'service %s %s %s\n' "$1" "$cs_unit" "$cs_file"; fi
    return 0
}

# emit_litellm_key ID PID ARGUMENTS: whether the settings file that LiteLLM reads has a master key:
# none, env (it takes LITELLM_MASTER_KEY), default (the example that everybody knows), set, or unread,
# with the path of the file in the container. ARGUMENTS is a list in JSON.
emit_litellm_key() {
    lk_file=$(printf '%s\n' "$3" | awk '{
        gsub(/\\[nrt]/, " ")
        gsub(/[][",\047;()\\]|\\u0026/, " ") # a shell can start it as well
        gsub(/=/, " ")
        n = split($0, word, " ")
        for (i = 1; i < n; i++) if (word[i] == "--config") { print word[i + 1]; exit }
        for (i = 1; i < n; i++) if (word[i] == "-c" && word[i + 1] ~ /\.ya?ml$/) { print word[i + 1]; exit }
    }')
    case "$lk_file" in
        '') printf 'litellm %s none\n' "$1"; return 0 ;;
        *[!A-Za-z0-9_./-]*) printf 'litellm %s unread\nunread|settings of LiteLLM|not found\n' "$1"; return 0 ;;
        /*) ;;
        *) lk_file="$(readlink "/proc/$2/cwd" 2>/dev/null || true)/${lk_file#./}" ;;
    esac
    lk_path="/proc/$2/root${lk_file}"
    # The container decides what is there: a pipe would keep the audit waiting.
    if [ ! -f "$lk_path" ] || [ ! -r "$lk_path" ]; then
        printf 'litellm %s unread %s\nunread|settings of LiteLLM in %s|not readable\n' "$1" "$lk_file" "$lk_file"
        return 0
    fi
    lk_state=$(head -c "$CRED_MAX" "$lk_path" 2>/dev/null | awk '
        /^[^[:space:]#]/ { inside = /^general_settings:/ }
        inside && /^[[:space:]]+["\047]?master_key["\047]?:/ {
            sub(/^[^:]*:[[:space:]]*/, "")
            sub(/[[:space:]]+#.*$/, "")
            gsub(/["\047[:space:]]/, "")
            state = $0 == "" ? "none" : $0 == "os.environ/LITELLM_MASTER_KEY" ? "env" : $0 == "sk-" "1234" ? "default" : "set"
        }
        END { print (state ? state : "none") }')
    printf 'litellm %s %s %s\n' "$1" "$lk_state" "$lk_file"
}

# emit_compose_files CONTAINERS: the lines in the Compose files of the running containers that set
# ports, privileges, devices, directories of the host, and names of variables:
# compose|file|line|service|text. unset|file|service|name is a variable that .env does not set, and
# without which the service does not get what its containers run with.
emit_compose_files() {
    # What containers have, in the words of a Compose file. It has passwords, and stays in this shell.
    cf_has='{{$has := printf "has %s " (index .Config.Labels "com.docker.compose.service")}}{{$has}}image={{.Config.Image}}{{println}}{{$has}}container_name={{.Name}}{{println}}{{$has}}user={{.Config.User}}{{println}}{{$has}}hostname={{.Config.Hostname}}{{println}}{{$has}}working_dir={{.Config.WorkingDir}}{{println}}{{$has}}restart={{.HostConfig.RestartPolicy.Name}}{{println}}{{$has}}network_mode={{.HostConfig.NetworkMode}}{{println}}{{$has}}privileged={{.HostConfig.Privileged}}{{println}}{{$has}}command={{range .Config.Cmd}}{{.}} {{end}}{{println}}{{$has}}entrypoint={{range .Config.Entrypoint}}{{.}} {{end}}{{println}}{{range .Config.Cmd}}{{$has}}{{.}}{{println}}{{end}}{{range .Config.Entrypoint}}{{$has}}{{.}}{{println}}{{end}}{{with .Config.Healthcheck}}{{range .Test}}{{$has}}{{.}}{{println}}{{end}}{{end}}{{range .Config.Env}}{{$has}}{{.}}{{println}}{{end}}{{range $k, $v := .Config.Labels}}{{$has}}{{$k}}={{$v}}{{println}}{{end}}{{range $k, $v := .HostConfig.LogConfig.Config}}{{$has}}{{$k}}={{$v}}{{println}}{{end}}{{range .HostConfig.ExtraHosts}}{{$has}}{{.}}{{println}}{{end}}{{range .HostConfig.Devices}}{{$has}}{{.PathOnHost}}:{{.PathInContainer}}{{println}}{{end}}{{range .Mounts}}{{$has}}{{.Source}}:{{.Destination}}{{println}}{{$has}}source={{.Source}}{{println}}{{$has}}{{.Name}}:{{.Destination}}{{println}}{{$has}}name={{.Name}}{{println}}{{end}}{{range $n, $x := .NetworkSettings.Networks}}{{$has}}{{$n}}{{println}}{{$has}}name={{$n}}{{println}}{{end}}{{range $p, $all := .HostConfig.PortBindings}}{{range $all}}{{$has}}port {{$p}} {{json .}}{{println}}{{end}}{{end}}'
    printf '%s\n' "$1" | awk '
        match($0, /^label [^ -][^ ]* com\.docker\.compose\.project(\.(config_files|working_dir|environment_file))?=/) {
            key = substr($0, 1, RLENGTH - 1)
            sub(/^.*\./, "", key)
            if (!($2 in known)) { known[$2] = 1; ids[++n] = $2 }
            value[$2, key] = substr($0, RLENGTH + 1)
        }
        END {
            for (i = 1; i <= n; i++) {
                p = value[ids[i], "project"] "|" value[ids[i], "working_dir"] "|" value[ids[i], "environment_file"] "|" value[ids[i], "config_files"]
                if (!(p in seen)) list[++m] = p
                seen[p] = seen[p] " " ids[i]
            }
            for (i = 1; i <= m; i++) print seen[list[i]] "|" list[i]
        }' | while IFS='|' read -r cf_ids cf_project cf_dir cf_env cf_files; do
        # shellcheck disable=SC2086
        cf_known=$(docker inspect --format "$cf_has" $cf_ids 2>/dev/null </dev/null || true
            printf '%s\n' "${cf_env:-.env}" | tr ',' '\n' | while IFS= read -r cf_file; do
                case "$cf_file" in (/*) ;; (*) cf_file="${cf_dir}/${cf_file}" ;; esac
                real_path "" "$cf_file" && [ -f "$cf_file" ] && [ -r "$cf_file" ] || continue
                awk 'sub(/^[[:space:]]*(export[[:space:]]+)?/, "") && /^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=/ { print "set " $0 }' "$cf_file"
            done)
        printf '%s\n' "$cf_files" | tr ',' '\n' | while IFS= read -r cf_file; do
            case "$cf_file" in /*) ;; *) continue ;; esac
            if ! real_path "" "$cf_file" || [ ! -f "$cf_file" ] || [ ! -r "$cf_file" ]; then
                printf 'unread|%s|not readable\n' "$cf_file"
            elif grep -Eq '^(configs|include|name|networks|secrets|services|version|volumes|x-[A-Za-z0-9_.-]+)[[:space:]]*:([[:space:]]|$)' "$cf_file"; then
                # Images bring labels as well, so the name can be that of any file.
                printf '%s\n' "$cf_known" | emit_compose_file "$cf_file" "$cf_dir" "$cf_project"
            fi
        done
    done
    return 0
}

# emit_compose_file FILE DIR PROJECT: the lines of one Compose file for emit_compose_files, with their
# indentation and without comments and values of variables. A variable that takes its value from
# another one, and an empty one, is in the environment of the container. A value that goes on over
# several lines counts as text, whatever it looks like. The first input is what the containers have
# and what .env sets. Awk would read the "\n" in the name of a directory as the end of a line in an
# option.
emit_compose_file() {
    CF_PATH="$1" CF_DIR="$2" CF_PROJECT="$3" awk '
        function emit(text) { print "compose|" f "|" FNR "|" service "|" substr($0, 1, col) text }
        function bare(s) { gsub(/^[[:space:]]*["\047]?|["\047]?[[:space:]]*$/, "", s); return s }
        function plainly(s) { gsub(/["\047\\]/, "", s); gsub(/[[:space:]]+/, " ", s); return s }
        function have(s) {
            has[box, s] = has["", s] = 1
            if (sub(/\/tcp$/, "", s)) has[box, s] = has["", s] = 1
            if (index(s, project "_") == 1) have(substr(s, length(project) + 2))
            if (match(s, /^[A-Za-z_][A-Za-z0-9_]*=./)) named[box, substr(s, 1, RLENGTH - 2)] = 1
        }
        # What s is when only .env sets variables. The names of others are in lost then, and what they give is
        # between two \001. must is set when nobody knows what they give.
        function fill(s,    out, i, c, deep, name, word, op, empty, v) {
            while ((i = index(s, "$")) > 0) {
                out = out substr(s, 1, i - 1)
                s = substr(s, i + 1)
                if (!match(s, /^([{]?[A-Za-z_][A-Za-z0-9_]*|[$])/)) { out = out "$"; continue }
                name = substr(s, 1, RLENGTH)
                s = substr(s, RLENGTH + 1)
                if (name == "$") { out = out name; continue }
                word = ""
                v = name
                if (sub(/^[{]/, "", name)) {
                    for (i = deep = 1; deep && i <= length(s); i++) {
                        c = substr(s, i, 1)
                        if (c == "{") deep++
                        if (c == "}") deep--
                    }
                    word = substr(s, 1, i - 2)
                    s = substr(s, i)
                    v = name
                }
                # A password with a "$" in it is a variable for Compose, but not for the person who wrote it.
                else if (key !~ plain && (name ~ /[a-z]/ || out ~ /[A-Za-z0-9]$/)) v = "..."
                op = ""
                empty = word ~ /^:/
                if (match(word, /^:?[-+?]/)) { op = substr(word, RLENGTH, 1); word = substr(word, RLENGTH + 1) }
                if (name in set && !(name in own)) {
                    v = set[name]
                    if (op == "-" && empty && v == "" || op == "+" && !(empty && v == "")) v = fill(word)
                    out = out v
                    continue
                }
                lost = lost " " v
                if (op == "?" || name in own && own[name] == "?") must = 1
                out = out "\001" (name in own ? own[name] : op == "-" ? fill(word) : "") "\001"
            }
            return out s
        }
        # Whether the containers have each part of a line that is between two \001. In part of a longer text, the
        # words have to be there.
        function same(s, part,    parts, n, i, k, v) {
            n = split(s, parts, depth || s ~ /^(-[[:space:]]+)?([^[:space:]]+:[[:space:]]+)?[[{]/ ? "[][{},]" : "\002")
            for (i = 1; i <= n; i++) {
                v = parts[i]
                if (!gsub(/\001/, "", v)) continue
                while (sub(/^[[:space:]]*-[[:space:]]+/, "", v)) { }
                k = ""
                if (match(v, /^[[:space:]]*["\047]?[A-Za-z0-9_.@\/-]+["\047]?:([[:space:]]+|$)/)) {
                    k = bare(substr(v, 1, RLENGTH))
                    sub(/["\047]?:$/, "=", k)
                    v = substr(v, RLENGTH + 1)
                }
                if (n == 1 && (part || key ~ /^(command|entrypoint|healthcheck)$/)) {
                    v = plainly(v)
                    if (v !~ /^ ?$/ && !index(words[service], " " k v " ") && !index(words[service], " " v " ")) return 0
                    continue
                }
                if (((service, k v) in has)) continue
                v = bare(v)
                if (v ~ /^[^:]+:\/[^:]*:[A-Za-z,]+$/) sub(/:[A-Za-z,]+$/, "", v)
                if (k == "" || k == "source=") sub(/^\.\//, dir "/", v)
                if (!((service, k v) in has)) return 0
            }
            return 1
        }
        function say(names,    list, n, i) {
            n = split(names, list, " ")
            for (i = 1; i <= n; i++) if (!((service, list[i]) in said)) { print "unset|" f "|" service "|" list[i]; said[service, list[i]] = 1 }
        }
        function unset(s, part) {
            if (key == "build") return # Compose uses the image that is there
            lost = must = ""
            if (key == "volumes" && match(s, /^(-[[:space:]]*)?(source:[[:space:]]*)?["\047]?~/)) {
                lost = "~"
                s = substr(s, 1, RLENGTH - 1) "\001" own["HOME"] "\001" substr(s, RLENGTH + 1)
            }
            s = fill(s)
            if (lost != "" && (must || !same(s, part))) say(lost)
        }
        # Follows the quotes, the brackets, and the texts of several lines, and returns the line without its comment.
        function follow(s,    i, c, start, first, from) {
            start = first = quote == "" # here starts a value, or the first word of the line
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                if (quote != "") {
                    if (c == "\\" && quote == "\"" || c == "\047" && quote == c && substr(s, i + 1, 1) == c) i++
                    else if (c == quote) quote = ""
                    continue
                }
                if (c ~ /[[:space:]]/) continue
                if (c == "#" && (i == 1 || substr(s, i - 1, 1) ~ /[[:space:]]/)) { s = substr(s, 1, i - 1); break }
                if (first && c == "-" && substr(s, i + 1, 1) ~ /^[[:space:]]?$/) { from = i; continue }
                if (start && c ~ /[!&]/) { while (substr(s, i + 1, 1) ~ /[^[:space:]]/) i++; continue }
                if (start && !depth && c ~ /[|>]/) { sub(/[[:space:]]+#.*$/, "", s); block = col + from; break }
                if (first) from = i
                first = 0
                if (start && c ~ /["\047]/) quote = c
                if (start && c ~ /[[{]/) { depth++; continue }
                if (depth && c ~ /[]}]/) depth--
                start = depth ? c ~ /[:,]/ : c == ":" && substr(s, i + 1, 1) ~ /^[[:space:]]?$/
            }
            sub(/[[:space:]]+$/, "", s)
            return s
        }
        BEGIN {
            f = ENVIRON["CF_PATH"]
            dir = ENVIRON["CF_DIR"]
            project = ENVIRON["CF_PROJECT"]
            plain = "^(<<|extends|image|privileged|network_mode|ports|volumes|cap_add|devices)$"
            links = "^<<:[[:space:]]*([*][A-Za-z0-9_.-]+|\\[[][*A-Za-z0-9_., -]+\\])$"
            # sudo sets these, so .env does not decide about them.
            own["HOME"] = "/root"
            own["USER"] = own["LOGNAME"] = "root"
            own["COMPOSE_PROJECT_NAME"] = project
            own["MAIL"] = own["PATH"] = own["PWD"] = own["SHELL"] = own["TERM"] = "?"
        }
        # The first input: "has SERVICE ..." and more lines of its text, then "set NAME=value".
        input == 1 && $1 == "set" {
            sub(/^set /, "")
            sub(/\r$/, "")
            name = v = $0
            sub(/[[:space:]]*=.*/, "", name)
            sub(/^[^=]*=[[:space:]]*/, "", v)
            if (v ~ /^".*"|^\047.*\047/) v = substr(v, 2, index(substr(v, 2), substr(v, 1, 1)) - 1)
            else sub(/[[:space:]]+(#.*)?$|^#.*$/, "", v)
            set[name] = v
            next
        }
        input == 1 {
            if ($1 == "has") {
                box = $2
                $0 = substr($0, length(box) + 6)
                if ($1 == "port") {
                    sub(/^port /, "")
                    port = $1
                    ip = $0
                    sub(/.*"HostIp":"/, "", ip)
                    sub(/".*/, "", ip)
                    sub(/.*"HostPort":"/, "")
                    sub(/".*/, "")
                    has[box, "published=" $0] = has["", "published=" $0] = 1
                    $0 = $0 ":" port
                    if (ip == "") { ip = "0.0.0.0"; have($0) }
                    $0 = ip ":" $0
                }
                sub(/^container_name=\//, "container_name=")
                have($0)
            }
            words[box] = words[box] " " plainly($0) " "
            words[""] = words[""] " " plainly($0) " "
            next
        }
        {
            sub(/\r$/, "")
            match($0, /^ */)
            col = RLENGTH
            body = substr($0, col + 1)
        }
        block && (col >= block || body == "") { unset(body, 1); next }
        { block = 0 }
        quote != "" {
            unset(body, 1)
            if (inside && body != "") {
                if (!col) cut = 1
                if (col <= (key == "environment" ? entry_col : key_col)) emit("\"")
            }
            follow(body)
            next
        }
        body ~ /^(#|$)/ { next }
        depth {
            unset(body)
            body = follow(body)
            if (key ~ plain) emit(body)
            next
        }
        { body = follow(body) }
        col == 0 {
            service = key = ""
            service_col = key_col = 0
            inside = body ~ /^services[[:space:]]*:$/
            if (inside) emit("services:")
        }
        !inside {
            if (col || body !~ /^name:/) unset(body) # the commands of a plan have the name of the project
            # What services can take from a template: the names of the settings, and anchors.
            at = index(body, ":")
            name = bare(substr(body, 1, at - 1))
            body = substr(body, at + 1)
            at = match(body, /^[[:space:]]+&[A-Za-z0-9_.-]+/) ? substr(body, 1, RLENGTH) : ""
            if (name == "<<") emit(("<<:" body) ~ links ? "<<:" body : "<<: inline")
            else if (name ~ /^[A-Za-z0-9_.-]+$/ && (!col && body == "" || at != "" || name ~ plain || name == "environment")) emit(name ":" at (at != "" && length(body) > length(at) ? " inline" : ""))
            next
        }
        col == 0 { next }
        !service_col { service_col = col }
        col <= service_col {
            service = body
            sub(/[[:space:]]*:.*$/, "", service)
            service = bare(service)
            key = ""
            key_col = 0
            emit(body ~ /:([[:space:]]+&[A-Za-z0-9_.-]+)?$/ ? body : substr(body, 1, index(body, ":")) " inline")
            if (cut) emit("\"")
            next
        }
        !key_col { key_col = col }
        col == key_col && body !~ /^-/ {
            key = body
            sub(/[[:space:]]*:.*$/, "", key)
            entry_col = 0
            if (key == "environment") {
                unset(body)
                emit(body ~ /:([[:space:]]+[&*][A-Za-z0-9_.-]+)?$/ ? body : "environment: inline")
                next
            }
        }
        key == "environment" {
            item = sub(/^-[[:space:]]+/, "", body)
            if (!entry_col) { entry_col = col; list = item }
            if (item) body = bare(body)
            at = index(body, item ? "=" : ":")
            name = bare(at ? substr(body, 1, at - 1) : body)
            if (name !~ /^([A-Za-z_][A-Za-z0-9_]*|<<)$/) name = ""
            if (col != entry_col || item != list || !item && !at) name = ""
            if (name == "" || at && (item || at < length(body))) unset(body, quote != "")
            else if (!(name in set) && (service, name) in named) say(name)
            if (name != "") emit(item ? "- " name : name ":")
            next
        }
        { unset(body, quote != "") }
        key == "<<" && body !~ links && body !~ /^-[[:space:]]+[*][A-Za-z0-9_.-]+$/ { body = body ~ /:$/ ? body : "<<: inline" }
        key ~ plain { emit(body) }' input=1 - input=2 "$1"
}

emit_lastlog() {
    if command -v lastlog >/dev/null 2>&1; then
        lastlog 2>/dev/null </dev/null || true
    elif command -v lastlog2 >/dev/null 2>&1; then
        lastlog2 2>/dev/null </dev/null || true
    fi
}

# emit_accounts: who can log in, what sudo lets them do, and what uses their accounts. No hash is printed.
emit_accounts() {
    if [ ! -r /etc/shadow ]; then
        echo "unread|/etc/shadow|permission denied"
        return 0
    fi
    awk -F: 'NF >= 2 {
        state = "set"
        if ($2 == "") state = "empty"
        else if ($2 ~ /^[!*]/) state = "locked"
        printf "%s:%s:%s\n", $1, state, $8
    }' /etc/shadow
    emit_sudo_rights
    # The programs of the host only: those of a container can have the number of an account by chance.
    ac_ns=$(readlink /proc/1/ns/pid 2>/dev/null | tr -cd '0-9' || true)
    ps -eo uid=,pidns=,comm= 2>/dev/null | awk -v ns="$ac_ns" '
        BEGIN {
            while ((getline line < "/etc/passwd") > 0) {
                split(line, p, ":")
                if (p[3] != 0 && p[7] !~ /\/(nologin|false|sync|halt|shutdown)$/) name[p[3]] = p[1]
            }
        }
        ($1 in name) && ($2 == ns || $2 == "-") && $3 !~ /^(systemd|\(sd-pam\))$/ {
            program = $3
            gsub(/[^A-Za-z0-9_.+-]/, "", program)
            if (program != "" && !(($1, program) in seen) && ++count[$1] <= 6) {
                seen[$1, program] = 1
                printf "runs|%s|%s\n", name[$1], program
            }
        }' || true
    for ac_file in /var/spool/cron/crontabs/* /var/spool/cron/*; do
        [ -f "$ac_file" ] && printf 'cron|%s\n' "$(basename "$ac_file")"
    done
    cat /etc/crontab /etc/cron.d/* 2>/dev/null | awk '
        BEGIN { while ((getline line < "/etc/passwd") > 0) { split(line, p, ":"); account[p[1]] = 1 } }
        /^[[:space:]]*(#|$)/ || $1 ~ /=/ || $2 == "=" { next }
        { user = $1 ~ /^@/ ? $2 : $6 }
        (user in account) && !(user in seen) { seen[user] = 1; print "cron|" user }' || true
    for ac_file in /var/lib/systemd/linger/*; do
        [ -f "$ac_file" ] && printf 'linger|%s\n' "$(basename "$ac_file")"
    done
    # systemd-logind notes every login. lastlog has none without a terminal: a deployment, a copy of files. Every user can
    # write to the journal, and the journal itself notes who did.
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -q --no-pager -o short-unix -r -n 20000 --since=-60d \
            _UID=0 MESSAGE_ID=8d45620c1a4348dbb17410da57c60c66 2>/dev/null </dev/null | awk '
            match($0, /of user [^ ]+/) {
                user = substr($0, RSTART + 8, RLENGTH - 8)
                gsub(/\047|\.$/, "", user)
                if (!(user in seen)) { seen[user] = 1; printf "session|%s|%d\n", user, $1 }
            }' || true
    fi
    return 0
}

# emit_sudo_rights: the rules of sudo for the accounts that somebody logs in to or that a rule names. sudo itself
# knows best which of them count: it resolves groups, aliases and hosts, and the last rule that matches wins.
emit_sudo_rights() {
    [ -r /etc/sudoers ] && command -v sudo >/dev/null 2>&1 || return 0
    # A file zz-kyuu-<user> overrules every other rule if it comes last in the directory, and the directory last here.
    awk -v file="$(ls /etc/sudoers.d 2>/dev/null | grep -v -e '\.' -e '~$' | tail -n 1)" '
        /^[[:space:]]*[#@]includedir[[:space:]]+"?\/etc\/sudoers\.d\/?"?[[:space:]]*$/ { last = 1; next }
        /^[[:space:]]*(#|$|Defaults|[A-Za-z]+_Alias)/ && !/^[[:space:]]*#include[[:space:]]/ { next }
        { last = 0 }
        END { if (last && file <= "zz-kyuu-~") print "sudoers_d|last" }' /etc/sudoers
    { cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null || true; echo "===passwd==="; cat /etc/passwd; } | awk '
        $0 == "===passwd===" { accounts = 1; next }
        !accounts { gsub(/[^A-Za-z0-9_.-]+/, " "); n = split($0, word, " "); for (i = 1; i <= n; i++) named[word[i]] = 1; next }
        { split($0, p, ":") }
        p[3] != 0 && (p[1] in named || p[7] !~ /\/(nologin|false|sync|halt|shutdown)$/) && ++count <= 50 { print p[1] }' |
        while IFS= read -r sr_user; do
            sudo -l -U "$sr_user" 2>/dev/null </dev/null | awk -v user="$sr_user" "$AWK_SUDO"'
                /^Matching Defaults/ { defaults = 1; next }
                /^User / { defaults = 0; rules = 1; next }
                defaults && /(^|[ ,])!authenticate(,|$)/ { printf "sudo|%s|!authenticate\n", user }
                rules && /^ +\(/ { printf "sudo|%s|%s\n", user, substr(sudo_rule($0), 2); some = 1 }
                END { if (rules && !some) printf "sudo|%s|\n", user }' || true
        done
    return 0
}
# <<< live system sections

# section HEADER COMMAND...: a section of the output. Users and programs of the host choose some of the names in it. None
# of them makes a header of its own.
section() {
    echo "===KYUU_$1==="
    shift
    se_out=$("$@")
    [ -z "$se_out" ] || printf '%s\n' "$se_out" | tr -d '\001-\010\013-\037\177' | sed 's/=KYUU_/= KYUU_/g'
}

# >>> web servers

AWK_PLACE='
# An address without account, path and query, or "_" where the account can end in more than one place.
function place(s,   kind, i) {
    i = index(s, "://"); kind = ""
    if (i) { kind = substr(s, 1, i + 2); s = substr(s, i + 3) }
    if (match(s, /[\/?#]/)) { if (index(substr(s, RSTART), "@")) return "_"; s = substr(s, 1, RSTART - 1) }
    sub(/^.*@/, "", s)
    return kind ~ /^(\$?[a-z][a-z0-9+._-]*:\/\/)?$/ && s ~ /^[][A-Za-z0-9_.:$*-]*$/ ? kind s : "_"
}
function name(s) { return s ~ /[ \t"\047`{};#]/ ? "_" : s }
function path(s) { return random(s) ? "_" : name(s) }
'
# The settings that the "websites" section leaves out: where requests go, which certificate visitors get, and what a
# web server tells about itself. The lines have the same numbers.
#
# The value of a variable is printed when requests go to it, or when it is one of those that Nginx Proxy Manager sets for
# a file with the rest. Of a condition only the variable is printed, and with "geo" those that depend on the address.
# "passes" is the program to which the directive on the same line sends requests.
WEB_MORE_NGINX='
BEGIN { BLOCKS = "^(http|server|location|if|upstream|geo)$"; split("$forward_scheme $server $port", U, " "); for (i in U) used[U[i]] = 1 }
function say(line) { L[++lines] = NR "\t" line }
function put(end,   d, i, out) {
    d = (n ? W[1] : "")
    if (end == "{") {
        for (i = 2; i <= n; i++) out = out W[i]
        if (d == "upstream") up = name(W[2])
        else if (d == "geo") say("geo\t" name(W[n]))
        else if (d == "if" && match(out, /^\(\$[A-Za-z0-9_]+/) && out !~ /^\(\$(uri|request_uri|document_uri)[^A-Za-z0-9_]/) say("if\t" substr(out, 2, RLENGTH - 1) "\t{")
        return
    }
    if (end == "}") { up = ""; return }
    if (d == "server" && up != "") say("upstream\t" up "\t" place(W[2]))
    else if (d == "set" && n == 3) { say("set\t" name(W[2]) "\t" place(W[3])); of[lines] = W[2] }
    else if (d ~ /^[a-z]+_pass$/) {
        say(d "\t" place(W[2]))
        while (match(W[2], /\$[A-Za-z0-9_]+/)) { used[substr(W[2], RSTART, RLENGTH)] = 1; W[2] = substr(W[2], RSTART + RLENGTH) }
    }
    else if (d == "ssl_certificate") say(d "\t" (W[2] ~ /^(data|engine|store):/ ? "_" : name(W[2])))
    else if (d ~ /^(ssl_(reject_handshake|verify_client|protocols|ecdh_curve|session_(cache|timeout|tickets))|server_tokens|http2|set_real_ip_from)$/) {
        out = d
        for (i = 2; i <= n; i++) out = out "\t" name(W[i])
        say(out)
    }
    # Whether the last address that the next program finds in the header is that of whoever connected here.
    else if (d == "proxy_set_header") say(d "\t" (tolower(W[2]) != "x-forwarded-for" ? "_" : "x-forwarded-for\t" (W[3] ~ /\$(proxy_add_x_forwarded_for|remote_addr)$/ ? "visitor" : "_")))
}
END { for (i = 1; i <= lines; i++) if (!(i in of) || of[i] in used) print L[i] }
'"$AWK_PLACE$NGINX_AWK"
WEB_MORE_APACHE="$AWK_RANDOM$AWK_PLACE"'
{
    line = $0; sub(/\r$/, "", line)
    if (more != "") { line = more " " line; more = "" }
    if (line ~ /\\$/) { more = substr(line, 1, length(line) - 1); next }
    sub(/^[ \t]+/, "", line); raw = line; gsub(/"/, "", line)
    if (line ~ /^</ && match(line, /.*>/)) line = substr(line, 1, RLENGTH - 1)
    n = split(line, W, /[ \t]+/); d = tolower(W[1])
    # Whether a log format begins with %h, and whether it is one that Apache comes with.
    if (d == "logformat") print NR "\t" d "\t" (raw !~ /%h/ ? "_" : raw ~ /^LogFormat "%h %l %u %t \\"%r\\" %>s %b( \\"%\{Referer\}i\\" \\"%\{User-Agent\}i\\"( %I %O)?)?" (common|combined|combinedio)$/ ? "stock" : "own")
    else if (d == "proxypass") { i = (W[2] ~ /^\// ? 3 : 2); if (n >= i) print NR "\t" d "\t" (i > 2 ? address(name(W[2])) : "") "\t" (W[i] == "!" ? "!" : place(W[i])) }
    else if (d == "rewriterule" && W[4] ~ /[[,](P|proxy)[],]/) { sub(/%\{REQUEST_URI\}.*/, "", W[3]); print NR "\tpasses\t" place(W[3]) }
    else if (d == "rewritecond" && W[2] ~ /^%\{[A-Za-z_]+(:[A-Za-z-]+)?\}$/ && W[2] !~ /REQUEST_(URI|FILENAME)/) print NR "\t" d "\t" W[2]
    else if (d ~ /^<proxy(match)?$/) { i = (W[2] == "~" ? 3 : 2); print NR "\t" (i > 2 ? "<proxymatch" : d) "\t" (W[i] ~ /@/ ? "_" : address(name(W[i]))) }
    else if (d ~ /^<(if|elseif|else)$/) print NR "\t<if"
    else if (d ~ /^(servertokens|sslengine|sslcertificatefile|sslverifyclient|remoteip(internal|trusted)proxy)$/) {
        line = d
        for (i = 2; i <= n; i++) line = line "\t" name(W[i])
        print NR "\t" line
    }
}
'
WEB_MORE_CADDY="$AWK_RANDOM$AWK_PLACE"'
{
    sub(/\r$/, "")
    if (text != "") { if ($1 == text) text = ""; next }
    if (match($0, /<<[A-Za-z0-9_-]+[ \t]*$/)) { text = substr($0, RSTART + 2); sub(/[ \t]+$/, "", text); next }
    if ($1 == "tls" && $2 ~ /^\//) print NR "\ttls\t" name($2)
    if ($1 == "servers" && $NF == "{") print NR "\tservers"
    if ($1 == "trusted_proxies" && $2 == "static") for (i = 3; i <= NF && $i !~ /^#/; i++) print NR "\ttrusted_proxies\t" name($i)
    if ($1 == "reverse_proxy") at = NR
    else if ($1 != "to" || !at) next
    for (i = 2; i <= NF && $i !~ /^[{#]/; i++) if (i > 2 || $i !~ /^([\/@]|\*$)/) print at "\tpasses\t" place($i)
}
'

# How many of the last requests in an access log came from where. A visitor is counted in his network, an address of this
# machine and of a private network by itself. Different browsers are different visitors. Programs do not call themselves one.
WEB_VISITORS='
function plain(s) {
    sub(/^::ffff:/, "", s); sub(/,$/, "", s)
    return s ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || s ~ /^[0-9a-fA-F:]+$/ && s ~ /:.*:/ ? tolower(s) : ""
}
function near(s) {
    return s ~ /^(127|10|192\.168|169\.254|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\./ || s ~ /^(::1$|f[cd]|fe[89ab])/
}
function value(key,   v) {
    if (!match($0, "\"" key "\": ?\\[?\"[^\"]*\"")) return ""
    v = substr($0, RSTART, RLENGTH - 1); sub(/^.*"/, "", v)
    return v
}
NR == 1 { next } # of which only the end may be there
{
    if ($0 ~ /^\{/) {
        who = value("client_ip"); if (who == "") who = value("remote_ip"); if (who == "") who = value("remote_addr")
        browser = value("User-Agent"); if (browser == "") browser = value("http_user_agent")
        sent = value("X-Forwarded-For")
        if (who == "") next
    } else {
        if (split($0, Q, "\"") < 3) next
        who = (plain($1) != "" ? $1 : $2); browser = Q[6]; sent = Q[8]
        if ($1 ~ /,$/) who = "-"
    }
    if (browser !~ /^Mozilla\//) browser = ""
    all++
    if (browser != "" && !((0, browser) in seen)) { seen[0, browser] = 1; browsers++ }
    who = plain(who)
    if (who == "") next
    if (!near(who)) {
        if (who ~ /:/) { split(who, P, ":"); who = P[1] ":" P[2] "::" } else sub(/[0-9]+$/, "0", who)
    }
    n[who]++
    if (sent == "-") without[who]++; else if (sent ~ /[0-9a-fA-F][.:]/) with[who]++
    if (browser != "" && !((who, browser) in seen)) { seen[who, browser] = 1; b[who]++ }
}
END { if (all) print "log|" all + 0 "|" browsers + 0; for (who in n) print "from|" who "|" n[who] "|" b[who] + 0 "|" with[who] + 0 "|" without[who] + 0 }
'

# web_visitors PID: where the requests in the access logs came from that a web server has open, and the router of its network.
web_visitors() {
    vi_gate=$(awk '$2 == "00000000" && $3 != "00000000" { for (i = 7; i > 0; i -= 2) print "0x" substr($3, i, 2); exit }' "/proc/$1/net/route" 2>/dev/null) || vi_gate=""
    # shellcheck disable=SC2086
    if [ -n "$vi_gate" ]; then printf 'gateway|%d.%d.%d.%d\n' $vi_gate; fi
    vi_seen="|"; vi_n=0
    for vi_fd in "/proc/$1/fd/"*; do
        vi_to=$(readlink "$vi_fd" 2>/dev/null) || continue
        case "$vi_to" in *error*|*"|"*|*[[:cntrl:]]*) continue ;; *log*) ;; *) continue ;; esac
        case "$vi_seen" in *"|$vi_to|"*) continue ;; esac
        if [ ! -f "$vi_fd" ] || late "" >/dev/null; then continue; fi
        vi_seen="$vi_seen$vi_to|"; vi_n=$((vi_n + 1))
        if [ "$vi_n" -gt 10 ]; then break; fi
        # shellcheck disable=SC2086
        vi_out=$($ws_run tail -c 1000000 "$vi_fd" 2>/dev/null | awk "$WEB_VISITORS" 2>/dev/null | sort -t'|' -k1,1r -k3,3nr | head -n 400)
        case "$vi_out" in log*) printf 'log|%s|%s\n' "$vi_to" "${vi_out#log|}" ;; esac
    done
}

# certificate_names FILE: the names in a certificate, with commas, and "|cloudflare" when only Cloudflare trusts it.
certificate_names() {
    # shellcheck disable=SC2086
    $ws_run openssl x509 -in "$1" -noout -text 2>/dev/null </dev/null | awk '
        /^ *Issuer:/ && /CloudFlare Origin/ { origin = "|cloudflare" }
        /^ *Subject:/ && match($0, /CN *= *[^,\/ ]+/) { cn = substr($0, RSTART, RLENGTH); sub(/^CN *= */, "", cn) }
        /DNS:/ { for (i = 1; i <= NF; i++) if ($i ~ /^DNS:/) { gsub(/^DNS:|,$/, "", $i); names = names (names == "" ? "" : ",") $i } }
        END { if (names == "") names = cn; if (names ~ /^[A-Za-z0-9.*_,-]+$/) print names origin }'
}

# changeable PATHS: which of these files and of the directories above them accounts other than root can change.
changeable() {
    printf '%s\n' "$1" | while IFS= read -r ch_f; do
        printf '%s\n' "$ch_f"
        readlink -f "$ch_f" 2>/dev/null || true
    done | awk '/^\// { while ($0 != "") { if (!seen[$0]++) print; sub(/\/[^\/]*$/, "") }; if (!seen["/"]++) print "/" }' |
        tr '\n' '\000' | xargs -0 sh -c 'exec find -L "$@" -maxdepth 0 \( ! -user 0 -o -perm "-20" -o -perm "-2" \) -print' sh 2>/dev/null |
        head -n 5
}

# emit_web_servers WEBSITES: what the output of emit_websites leaves out about each web server in it.
emit_web_servers() {
    if timeout 5 true >/dev/null 2>&1; then ws_run="timeout${NL}5"; fi
    time_for 15
    printf '%s\n' "$1" | awk -F'|' '$1 == "server" && $5 != "?" && !seen[$0]++' | while IFS='|' read -r wv_x wv_kind wv_exe wv_conf wv_id wv_by; do
        export WV_LINE="server|$wv_kind|$wv_exe|$wv_conf|$wv_id|$wv_by"
        printf '%s\n' "$WV_LINE"
        wv_what="the settings of $wv_kind in $wv_conf"
        if late "$wv_what"; then continue; fi
        case "$wv_kind" in
            nginx) wv_names=nginx; wv_awk="$WEB_MORE_NGINX" ;;
            apache) wv_names="apache2 httpd"; wv_awk="$WEB_MORE_APACHE" ;;
            *) wv_names=caddy; wv_awk="$WEB_MORE_CADDY" ;;
        esac
        wv_pre=""; wv_mounts=""
        if [ "$wv_id" != "-" ]; then
            for wv_p in $(for wv_n in $wv_names; do web_pids "$wv_n"; done); do
                [ "$(readlink "/proc/$wv_p/exe" 2>/dev/null | sed 's/ (deleted)$//')" = "$wv_exe" ] || continue
                if grep -v '/user\.slice/' "/proc/$wv_p/cgroup" 2>/dev/null | grep -q "$wv_id"; then wv_pre="/proc/$wv_p/root"; break; fi
            done
            if [ -z "$wv_pre" ]; then unread "$wv_what" "it does not run any more"; continue; fi
            for wv_engine in docker podman; do
                [ -z "$wv_mounts" ] && command -v "$wv_engine" >/dev/null 2>&1 || continue
                wv_mounts=$("$wv_engine" inspect --format '{{range .Mounts}}{{.Destination}}|{{.Source}}{{println}}{{end}}' "$wv_id" 2>/dev/null </dev/null) || wv_mounts=""
            done
        fi
        if [ "$wv_kind" = "nginx" ] && disk_file "$wv_pre" "$wv_exe"; then
            # shellcheck disable=SC2086
            printf 'version|%s\n' "$($ws_run grep -a -o 'nginx/[0-9][0-9.]*' "$wv_pre$rp_path" 2>/dev/null | head -n 1)"
            # shellcheck disable=SC2086
            if $ws_run grep -q ssl_reject_handshake "$wv_pre$rp_path" 2>/dev/null; then echo "rejects"; fi
        fi
        # shellcheck disable=SC2086
        if [ "$wv_kind" = "apache" ] && disk_file "$wv_pre" "$wv_exe"; then printf 'version|%s\n' "$($ws_run grep -a -o 'Apache/[0-9][0-9.]*' "$wv_pre$rp_path" 2>/dev/null | head -n 1)"; fi
        # shellcheck disable=SC2086
        if [ "$wv_kind" = "caddy" ] && disk_file "$wv_pre" "$wv_exe" && $ws_run grep -q trusted_proxies_strict "$wv_pre$rp_path" 2>/dev/null; then echo "strict"; fi
        if [ "$wv_id" = "-" ]; then
            for wv_p in $(for wv_n in $wv_names; do web_pids "$wv_n"; done); do
                [ "$(readlink "/proc/$wv_p/exe" 2>/dev/null | sed 's/ (deleted)$//')" = "$wv_exe" ] || continue
                # shellcheck disable=SC3013
                if [ "/proc/$wv_p/root" -ef /proc/1/root ]; then break; fi
            done
        fi
        # A line for each file and each directory of files: its name, and where it is without links.
        wv_files=$(printf '%s\n' "$1" | awk -F'|' '$1 == "server" { on = ($0 == ENVIRON["WV_LINE"]) } on && $1 == "conf" { print $2 "|" $3 }')
        wv_dirs=$(printf '%s\n' "$1" | awk -F'\t' -v dir="${wv_conf%/*}" '
            /^server\|/ { on = ($0 == ENVIRON["WV_LINE"]) }
            on && $2 ~ /^(include|includeoptional)$/ { d = $3; if (d !~ /^\//) d = dir "/" d; sub(/\/[^\/]*$/, "", d); if (d !~ /[*?[]/ && !seen[d]++) print d }' |
            while IFS= read -r wv_d; do if real_path "$wv_pre" "$wv_d"; then printf '%s|%s\n' "$wv_d" "$rp_path"; fi; done)
        printf '%s\n' "$wv_dirs" | awk -F'|' 'NF && $1 != $2 { print "link|" $0 }'
        if [ "$wv_id" = "-" ]; then
            wv_others=$(changeable "$wv_exe$NL$(printf '%s\n%s\n' "$wv_files" "$wv_dirs" | cut -d'|' -f1)")
            if [ -z "$wv_others" ] && [ "$wv_by" != "root" ]; then wv_others="$wv_exe"; fi
        else
            wv_others=$(changeable "$(printf '%s\n%s\n' "$wv_files" "$wv_dirs" | cut -d'|' -f2 | WV_MOUNTS="$wv_mounts" awk '
                BEGIN { n = split(ENVIRON["WV_MOUNTS"], M, "\n") }
                {
                    best = ""; to = ""
                    for (i = 1; i <= n; i++) {
                        split(M[i], P, "|")
                        if (P[1] != "" && index($0 "/", P[1] "/") == 1 && length(P[1]) > length(best)) { best = P[1]; to = P[2] substr($0, length(best) + 1) }
                    }
                    if (to != "") print to
                }')")
            if [ "$wv_by" != "root" ]; then wv_others="$wv_exe$NL$wv_others"; fi
        fi
        printf '%s\n' "$wv_others" | awk 'NF { print "others|" $0 }'
        wv_out=$(printf '%s\n' "$wv_files" | while IFS='|' read -r wv_f wv_at; do
            if [ -z "$wv_f" ]; then continue; fi
            if late "$wv_what"; then break; fi
            # The account that owns the directory can have put something else there since.
            if ! disk_file "$wv_pre" "$wv_at" || [ "$rp_path" != "$wv_at" ]; then unread "$wv_what" "$wv_f has changed"; break; fi
            # What a fix sees when it leaves out its own lines: the last line has an end.
            # shellcheck disable=SC2086
            printf 'conf|%s\nsum|%s\n' "$wv_f" "$($ws_run grep -a '' "$wv_pre$wv_at" 2>/dev/null | cksum | cut -d' ' -f1)"
            web_read "$wv_pre$wv_at" "$wv_awk" || :
        done)
        printf '%s\n' "$wv_out"
        printf '%s\n' "$wv_out" | awk -F'\t' '$2 ~ /^(ssl_certificate|sslcertificatefile|tls)$/ && $3 != "_" && !seen[$3]++ { print $3 }' | while IFS= read -r wv_c; do
            if late "$wv_what"; then break; fi
            case "$wv_c" in /*) wv_at="$wv_c" ;; *) wv_at="${wv_conf%/*}/$wv_c" ;; esac
            if disk_file "$wv_pre" "$wv_at"; then printf 'cert|%s|%s\n' "$wv_c" "$(certificate_names "$wv_pre$rp_path")"; fi
        done
        web_visitors "${wv_p:-0}"
    done
    return 0
}
# <<< web servers

# emit_decoy_logs: whether the owner of the host named logs of honeypots for "kyuu-look.sh decoys".
emit_decoy_logs() {
    [ ! -e /etc/kyuu/decoy-logs ] || echo yes
}

is_root() {
    [ "$(id -u 2>/dev/null || echo 1)" = "0" ]
}

# emit_fail2ban: what a running fail2ban watches, and the addresses that it never blocks. Only root can ask it.
emit_fail2ban() {
    command -v fail2ban-client >/dev/null 2>&1 && is_root || return 0
    ef_run=""
    if timeout 5 true >/dev/null 2>&1; then ef_run="timeout 10"; fi
    # shellcheck disable=SC2086
    ef_jails=$($ef_run fail2ban-client status 2>/dev/null </dev/null | sed -n 's/^.*Jail list:[[:space:]]*//p' | tr -d ',') || ef_jails=""
    for ef_jail in $(printf '%s\n' "$ef_jails" | tr ' ' '\n' | grep -E '^[A-Za-z0-9_.-]{1,64}$' | head -n 50); do
        echo "jail|$ef_jail"
        # shellcheck disable=SC2086
        $ef_run fail2ban-client get "$ef_jail" ignoreip 2>/dev/null </dev/null | sed -n 's/^[|`]- //p'
    done | awk '/^jail\|/ { print; next } $1 ~ /^[A-Za-z0-9.:\/_-]+$/ && length($1) <= 253 && !seen[$1]++ && ++n <= 500 { print "ignore|" $1 }'
}

# Privileged read-only helper mode invoked strictly via /etc/sudoers.d/kyuu-ro
# with zero user-controlled parameters.
if [ "$MODE" = "protected" ]; then
    section PROTECTED_CREDENTIAL_FILES emit_credential_files "" "/etc/passwd" protected
    section PROTECTED_SUDOERS emit_sudoers_files "/etc"
    section PROTECTED_AUTHORIZED_KEYS emit_authorized_keys "/etc/passwd" "" "$(key_files)"
    PROTECTED_SOCKETS=$(emit_sockets)
    section PROTECTED_SOCKETS printf '%s\n' "$PROTECTED_SOCKETS"
    section PROTECTED_SERVICES emit_services "$PROTECTED_SOCKETS"
    section PROTECTED_LOADED emit_loaded
    section PROTECTED_FIREWALL emit_firewall
    section PROTECTED_SSHD emit_sshd
    PROTECTED_CONTAINERS=$(emit_containers)
    section PROTECTED_CONTAINERS printf '%s\n' "$PROTECTED_CONTAINERS" "$(emit_compose_files "$PROTECTED_CONTAINERS")"
    PROTECTED_APP_FILES=$(emit_app_files "" "$PROTECTED_CONTAINERS")
    section PROTECTED_APP_FILES printf '%s\n' "$PROTECTED_APP_FILES"
    PROTECTED_WEBSITES=$(emit_websites "$PROTECTED_APP_FILES")
    section PROTECTED_WEBSITES printf '%s\n' "$PROTECTED_WEBSITES"
    section PROTECTED_WEB_SERVERS emit_web_servers "$PROTECTED_WEBSITES"
    section PROTECTED_PROGRAMS emit_programs
    section PROTECTED_ACCOUNTS emit_accounts
    section PROTECTED_LASTLOG emit_lastlog
    section PROTECTED_DECOY_LOGS emit_decoy_logs
    section PROTECTED_BANS emit_fail2ban
    exit 0
fi

ETC_DIR="${ROOT_PREFIX}/etc"
VAR_DIR="${ROOT_PREFIX}/var"

# The sections only root can read come from the sudo-allowed --read-protected call.
PROTECTED_OUT=""
if [ -z "$ROOT_PREFIX" ] && ! is_root && [ -x /usr/local/bin/kyuu-readonly-collect.sh ] && command -v sudo >/dev/null 2>&1; then
    PROTECTED_OUT=$(sudo -n /usr/local/bin/kyuu-readonly-collect.sh --read-protected 2>/dev/null </dev/null || true)
fi

has_protected() {
    case "$PROTECTED_OUT" in
        *"===KYUU_PROTECTED_$1==="*) return 0 ;;
    esac
    return 1
}

protected_section() {
    printf '%s\n' "$PROTECTED_OUT" | awk -v want="===KYUU_PROTECTED_$1===" '
        /^===KYUU_PROTECTED_[A-Z_]+===$/ { flag = ($0 == want); next }
        flag { print }
    '
}

# either NAME COMMAND...: what the privileged call printed, or the output of a command where that has nothing.
either() {
    if has_protected "$1"; then protected_section "$1"; else shift; "$@"; fi
}

# fixture_section FILE...: a section of a recorded host, kept under network/.
fixture_section() {
    for fs_file in "$@"; do
        if [ -r "${ROOT_PREFIX}/network/$fs_file" ]; then cat "${ROOT_PREFIX}/network/$fs_file"; fi
    done
}

emit_tunnels() {
    et_found=0
    if command -v ip >/dev/null 2>&1; then
        et_addr=$(ip -o -4 addr show dev tailscale0 2>/dev/null </dev/null | awk '{print $4}' || true)
        if [ -n "$et_addr" ]; then
            echo "tailscale interface=tailscale0 ipv4=${et_addr}"
            et_found=1
        fi
        for et_iface in $(ip -o link show type wireguard 2>/dev/null </dev/null | awk -F': ' '{print $2}' || true); do
            et_addr=$(ip -o -4 addr show dev "$et_iface" 2>/dev/null </dev/null | awk '{print $4}' || true)
            echo "wireguard interface=${et_iface} ipv4=${et_addr:-none}"
            et_found=1
        done
    fi
    if command -v pgrep >/dev/null 2>&1 && pgrep -x cloudflared >/dev/null 2>&1; then
        echo "cloudflare_tunnel process=cloudflared status=active"
        et_found=1
    fi
    if [ "$et_found" -eq 0 ]; then
        echo "none"
    fi
}

# emit_access_sections: the rules of sudo and the keys that log in.
emit_access_sections() {
    section SECTION:sudoers either SUDOERS emit_sudoers_files "$ETC_DIR"
    if has_protected AUTHORIZED_KEYS; then
        section SECTION:authorized_keys protected_section AUTHORIZED_KEYS
    elif [ -n "$ROOT_PREFIX" ]; then
        section SECTION:authorized_keys emit_authorized_keys "${ETC_DIR}/passwd" "$ROOT_PREFIX" ".ssh/authorized_keys .ssh/authorized_keys2"
    else
        section SECTION:authorized_keys emit_authorized_keys "/etc/passwd" "" "$(key_files)"
    fi
}

emit_live_sections() {
    if [ -n "$ROOT_PREFIX" ]; then
        section SECTION:listening_sockets fixture_section listening_sockets.txt
        section SECTION:services fixture_section services.txt
        section SECTION:loaded fixture_section loaded.txt
        section SECTION:updates fixture_section updates.txt
        section SECTION:firewall fixture_section ufw_status.txt firewall.txt
        section SECTION:network fixture_section network.txt
        section SECTION:sshd fixture_section sshd.txt
        section SECTION:containers fixture_section containers.txt
        section SECTION:app_files emit_app_files "$ROOT_PREFIX" ""
        section SECTION:websites fixture_section websites.txt
        section SECTION:web_servers fixture_section web_servers.txt
        section SECTION:programs fixture_section programs.txt
        section SECTION:accounts fixture_section accounts.txt
        section SECTION:fail2ban fixture_section fail2ban.txt
        if [ -r "${ROOT_PREFIX}/network/tunnels.txt" ]; then
            section SECTION:tunnels fixture_section tunnels.txt
        else
            section SECTION:tunnels echo none
        fi
        return 0
    fi

    LIVE_SOCKETS=$(either SOCKETS emit_sockets)
    section SECTION:listening_sockets printf '%s\n' "$LIVE_SOCKETS"
    section SECTION:services either SERVICES emit_services "$LIVE_SOCKETS"
    section SECTION:loaded either LOADED emit_loaded
    section SECTION:updates emit_updates
    section SECTION:firewall either FIREWALL emit_firewall
    section SECTION:network emit_network
    section SECTION:sshd either SSHD emit_sshd
    if has_protected CONTAINERS; then
        section SECTION:containers protected_section CONTAINERS
    else
        LIVE_CONTAINERS=$(emit_containers)
        section SECTION:containers printf '%s\n' "$LIVE_CONTAINERS" "$(emit_compose_files "$LIVE_CONTAINERS")"
    fi
    if has_protected APP_FILES; then
        section SECTION:app_files protected_section APP_FILES
        section SECTION:websites protected_section WEBSITES
        section SECTION:web_servers protected_section WEB_SERVERS
        section SECTION:programs protected_section PROGRAMS
    else
        LIVE_APP_FILES=$(
            if ! is_root; then unread ".env and Compose files in directories closed to this account" "permission denied"; fi
            emit_app_files "" "${LIVE_CONTAINERS:-}"
        )
        section SECTION:app_files printf '%s\n' "$LIVE_APP_FILES"
        LIVE_WEBSITES=$(emit_websites "$LIVE_APP_FILES")
        section SECTION:websites printf '%s\n' "$LIVE_WEBSITES"
        section SECTION:web_servers emit_web_servers "$LIVE_WEBSITES"
        section SECTION:programs emit_programs
    fi
    section SECTION:accounts either ACCOUNTS emit_accounts
    section SECTION:fail2ban either BANS emit_fail2ban
    section SECTION:tunnels emit_tunnels
}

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
echo "collector=${COLLECTOR_VERSION}"
if [ -z "$ROOT_PREFIX" ]; then
    echo "kernel=$(uname -r 2>/dev/null || true)"
    echo "decoy_logs=$(either DECOY_LOGS emit_decoy_logs)"
fi

if [ "$MODE" = "live" ]; then
    emit_access_sections
    emit_live_sections
    echo "===KYUU_END==="
    exit 0
fi

# 1. passwd
echo "===KYUU_SECTION:passwd==="
if [ -r "${ETC_DIR}/passwd" ]; then
    without_values "${ETC_DIR}/passwd"
fi

# 2. group
echo "===KYUU_SECTION:group==="
if [ -r "${ETC_DIR}/group" ]; then
    without_values "${ETC_DIR}/group"
fi

# 3. sudoers & 4. authorized_keys
emit_access_sections

# 5. lastlog
if [ -n "$ROOT_PREFIX" ] && [ -r "${VAR_DIR}/log/lastlog.txt" ]; then
    section SECTION:lastlog cat "${VAR_DIR}/log/lastlog.txt"
else
    section SECTION:lastlog either LASTLOG emit_lastlog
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
        function flush() {
            if (ok && pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\t%s\t%s\n", pkg, ver, arch, src, srcver, hold
            }
            pkg=""; ver=""; arch=""; src=""; srcver=""; hold=""; ok=0
        }
        /^Package:/ { pkg=$2 }
        /^Status:/ { ok = ($4 == "installed"); if ($2 == "hold") hold = "hold" }
        /^Architecture:/ { arch=$2 }
        /^Source:/ { src=$2; srcver=$3; gsub(/[()]/, "", srcver) }
        /^Version:/ { ver=$2 }
        /^$/ { flush() }
        END { flush() }
    ' "${VAR_DIR}/lib/dpkg/status"
elif [ -z "$ROOT_PREFIX" ] && command -v rpm >/dev/null 2>&1; then
    echo "manager=rpm os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    # rpm of Red Hat 7 does not know modules.
    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{VENDOR}\n' 2>/dev/null ||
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

# 7. running system: sockets, services, firewall, network, sshd, containers, application files, websites, programs,
# accounts, tunnels
emit_live_sections

# 8. proxy_configs (Caddy / nginx / Traefik): only the names of websites, their paths, and where requests go.
PROXY_AWK_NGINX='
BEGIN { BLOCKS = "^(http|server|upstream|location)$" }
function put(end,   d, i, out) {
    d = (n ? W[1] : ""); out = d
    if (d == "" && end == "}") { print "}"; return }
    if (d == "server" && end == ";" || d == "proxy_pass") out = d " " place(W[2])
    else if (d == "location") out = d " " path(W[n])
    else if (d ~ /^(upstream|listen|server_name)$/) { for (i = 2; i <= n; i++) out = out " " name(W[i]) }
    else if (d ~ /^(proxy_intercept_errors|ssl_reject_handshake)$/) out = d " " (W[2] == "on" ? "on" : "off")
    else if (d == "ssl_certificate") out = d " _"
    else if (d !~ /^(http|server)$/) return
    print out (end == ";" ? ";" : " {")
}
'"$NGINX_AWK"
PROXY_AWK_CADDY='
{
    sub(/\r$/, "")
    if (text != "") { if ($1 == text) text = ""; next }
    if (match($0, /<<[A-Za-z0-9_-]+[ \t]*$/)) { text = substr($0, RSTART + 2); sub(/[ \t]+$/, "", text); next }
    sub(/(^|[ \t])#.*/, "")
    if ($0 ~ /^[ \t]*}/) { if (depth > 0) { depth--; print "}" }; next }
    opens = ($NF == "{"); words = NF - opens; out = ""
    if (depth == 0) {
        # The names of a website can go on in the next line, and so can the brace.
        goes_on = ($0 ~ /,[ \t]*$/)
        for (i = 1; i <= words && $1 !~ /^\(/; i++) { gsub(/[{},]/, "", $i); out = out (i > 1 ? ", " : "") place($i) }
        if ($1 ~ /^\(/) out = "(snippet)"
        if (names != "" && (words == 0 || more)) out = names (out == "" ? "" : ", " out)
        names = opens ? "" : out; more = goes_on
    } else if ($1 ~ /^(handle|handle_path|route)$/) out = $1 (words > 1 ? " " path($2) : "")
    else if ($1 ~ /^(handle_errors|abort)$/) out = $1
    else if ($1 == "reverse_proxy") {
        out = $1
        for (i = 2; i <= words; i++) out = out " " (i == 2 && $2 ~ /^[\/@]/ ? path($2) : place($i))
    } else if (opens) out = "other"
    if (opens) depth++
    if (opens || depth > 0 && out != "") print out (opens ? (out == "" ? "{" : " {") : "")
}
'
PROXY_AWK_TRAEFIK='
function plain(s) { return s ~ /^[A-Za-z0-9_.@-]+$/ ? s : "_" }
{
    sub(/\r$/, ""); line = $0; sub(/^[ \t]+/, "", line)
    if (line == "" || line ~ /^#/) next
    ind = length($0) - length(line)
    item = (line ~ /^-([ \t]|$)/)
    while (sp > 0 && at[sp] + !item > ind) sp--
    if (item) { sub(/^-[ \t]*/, "", line); ind = length($0) - length(line) }
    k = ""; value = line
    if (match(line, /^["\047]?[A-Za-z0-9_.@\/-]+["\047]?:([ \t]|$)/)) {
        k = substr(line, 1, RLENGTH); value = substr(line, RLENGTH + 1); gsub(/["\047: \t]/, "", k); sub(/^[ \t]+/, "", value)
    }
    q = substr(value, 1, 1)
    if (q == "\"" || q == "\047") { value = substr(value, 2); i = index(value, q); if (i) value = substr(value, 1, i - 1) }
    else { sub(/[ \t]#.*/, "", value); sub(/[ \t]+$/, "", value) }
    where = ""; for (i = 1; i <= sp; i++) where = where key[i] "/"
    if (k != "") { sp++; key[sp] = plain(k); at[sp] = ind; where = where key[sp] }
    out = ""
    if (where ~ /^(entryPoints|http|entryPoints\/[^\/]+|http\/(routers|services)(\/[^\/]+)?|http\/routers\/[^\/]+\/entryPoints|http\/services\/[^\/]+\/loadBalancer(\/servers)?)$/) {
        out = key[sp] ":"
        if (where ~ /entryPoints$/ && value ~ /^\[[A-Za-z0-9_, "\047-]*\]$/) out = out " " value
    } else if (where ~ /^entryPoints\/[^\/]+\/address$/) out = "address: \"" place(value) "\""
    else if (where ~ /^http\/routers\/[^\/]+\/rule$/) out = "rule: \"" rule(value) "\""
    else if (where ~ /^http\/routers\/[^\/]+\/service$/) out = "service: \"" plain(value) "\""
    else if (where ~ /^http\/services\/[^\/]+\/loadBalancer\/servers\/url$/) out = "url: \"" place(value) "\""
    else if (item && where ~ /^http\/routers\/[^\/]+\/entryPoints\/$/) out = "\"" plain(value) "\""
    else if (line != "" || where !~ /^http\/services\/[^\/]+\/loadBalancer\/servers\/$/) next
    print substr($0, 1, ind) out
}
'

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
        case "$rel_cfg" in
            */Caddyfile) awk "$AWK_RANDOM$AWK_PLACE$PROXY_AWK_CADDY" "$full_cfg" ;;
            */nginx.conf) awk -v SQ="'" "$AWK_PLACE$PROXY_AWK_NGINX" "$full_cfg" ;;
            *) awk "$AWK_RANDOM$AWK_PLACE$AWK_TRAEFIK_RULE$PROXY_AWK_TRAEFIK" "$full_cfg" ;;
        esac
        printed_proxy=1
    fi
done
if [ "$printed_proxy" -eq 0 ]; then
    echo "none"
fi

# Credential files (AI tools, cloud CLIs, kubeconfig, git, SSH keys, LLM gateway configs):
# metadata, key names and truncated SHA-256 fingerprints only. Privileged mode reads every
# home through the sudo-allowed --read-protected call; otherwise only readable files.
if [ -n "$ROOT_PREFIX" ]; then
    section SECTION:credential_files emit_credential_files "$ROOT_PREFIX" "${ETC_DIR}/passwd" fixture
else
    CRED_SCAN_MODE="user"
    if is_root; then
        CRED_SCAN_MODE="root"
    fi
    section SECTION:credential_files either CREDENTIAL_FILES emit_credential_files "" "/etc/passwd" "$CRED_SCAN_MODE"
fi

echo "===KYUU_END==="
