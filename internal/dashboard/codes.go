package dashboard

import (
	"errors"
	"net/http"
)

// Codes name why the console cannot do something. i18n.js holds the text for each one, in the languages of the page.
// The first group also explains why a pending action cannot be approved.
const (
	CodeNoRuntime       = "runtime"     // no `enforcement:` in kyuu.yaml
	CodeNoHostChannel   = "host"        // no write account on the target
	CodeNoEdge          = "edge"        // no Cloudflare
	CodeNoLocalWAF      = "local_waf"   // the rule is for the local proxy, which is off
	CodeNoChannel       = "no_channel"  // nothing that can be set up would carry out the action
	CodeNoWAFModify     = "waf_modify"  // auto_defense.allow_waf_modify is false
	CodeNoApprover      = "approver"    // the console is not in cloudflare.waf.allowed_approvers
	CodePaused          = "paused"      // the mode in effect does not execute actions
	CodeHandled         = "handled"     // approved, rejected or undone meanwhile
	CodeLate            = "late"        // the approval window is over
	CodeRefused         = "refused"     // a deny rule or a guard
	CodeRuleChanged     = "changed"     // another rule now waits for approval
	CodeUnconfirmed     = "unconfirmed" // the outcome of a write is not known yet
	CodeOldScript       = "old_script"  // the server has the kyuu-enforce.sh of an earlier KYUU
	CodePF              = "pf"          // pf on this Mac does not read the rules of KYUU
	CodeNoTool          = "no_tool"     // the server has neither nft nor iptables
	CodeNotAddress      = "address"     // what was entered is no address
	CodeBusy            = "busy"        // the chat is still running
	CodeNotServer       = "server"      // what was entered is not the address of a server
	CodeSameHost        = "same_host"   // another server in kyuu.yaml has this address
	CodeOtherHost       = "other_host"  // this address is known to be another server
	CodeNoKeyFile       = "no_key_file" // the key file of the person cannot be read
	CodePassphrase      = "passphrase"  // the passphrase does not open the vault
	CodeHasBlocks       = "has_blocks"  // KYUU still blocks something on this server
	CodeBlocksStay      = "blocks_stay" // the same, and the server does not answer
	CodeNoFirewall      = "no_firewall" // the same, and the server has no firewall tool to undo it with
	CodeUnknownKey      = "unknown_key" // nothing about the API key says whose it is
	CodeKeyRefused      = "key_refused" // the AI provider does not accept the API key
	CodeNoAnswer        = "no_answer"   // the AI provider did not answer the test question
	CodeBadName         = "bad_name"    // a name that the leaderboard does not take
	CodeSignIn          = "sign_in"
	CodeWrongToken      = "wrong_token"      // the access token of the console is another one
	CodeWait            = "wait"             // too many wrong tokens
	CodeNoFolder        = "folder"           // no folder with source code
	CodeCFToken         = "cf_refused"       // Cloudflare did not accept the token
	CodeCFWriteToken    = "cf_write_token"   // the read token can also write
	CodeCFSameToken     = "cf_same_token"    // the blocking token is the same as the read token
	CodeCFNoZones       = "cf_no_zones"      // no Cloudflare zone was selected
	CodeCFWAFPerm       = "cf_waf_perm"      // the blocking token cannot manage WAF rules on this zone
	CodeCFHasBlocks     = "cf_has_blocks"    // KYUU still has an active rule on Cloudflare
	CodeCFUnreachable   = "cf_unreachable"   // could not reach Cloudflare
	CodeMailUnsupported = "mail_unsupported" // Outlook/Hotmail no longer take a password over SMTP
	CodeNeedSMTP        = "need_smtp"        // no SRV record found; operator must enter host:port
	CodeNoEvent         = "no_event"         // recorded event could not be found
	CodeBadPeriod       = "bad_period"       // start or end of period is invalid
	CodeMailBad         = "mail_bad"         // mail settings are missing or invalid
	CodeTooShort        = "too_short"        // the password for a new backup or vault is too short
	CodeNotBackup       = "not_backup"       // the file is no backup of KYUU
	CodeBackupKey       = "backup_key"       // the password does not open the backup
	CodeBackupDamaged   = "backup_damaged"   // the backup is not whole
	CodeBackupNewer     = "backup_newer"     // a newer KYUU made the backup
	CodeActiveBlocks    = "active_blocks"    // KYUU still blocks something somewhere
	CodePingAddress     = "ping_address"     // what was entered is no address of a monitoring service
	CodePingFailed      = "ping_failed"      // the monitoring service did not answer
	CodeNotifyBad       = "notify_bad"       // what was entered is no notification channel
	CodeNotifyFailed    = "notify_failed"    // the test message did not arrive
	CodeNotifyNone      = "notify_none"      // no notification channel would take the message
	CodeNoRelease       = "no_release"       // GitHub did not answer
	CodeBadLabel        = "bad_label"        // a name for a server or a site that KYUU does not take
	CodeNameTaken       = "name_taken"       // another server or site has this name
	CodeNotSite         = "not_site"         // what was entered is not the name of a website
	CodeNoCoder         = "no_coder"         // neither Claude Code nor Codex can be started
	CodeOtherSite       = "other_site"       // nothing in the folder names the website
	CodePartOnly        = "part_only"        // the folder has more files than KYUU copies for an AI
	CodeNoAlert         = "no_alert"         // no alert has this number
	CodeFilesChanged    = "files_changed"    // the source code is no longer the one that the AI began with
	CodeWorkChanged     = "work_changed"     // the AI did something else since the person looked
	CodeTriedLately     = "tried_lately"     // a decoy that points to the same server was tried a moment ago
	CodeNoRoom          = "no_room"          // the disk has no room to make the database smaller
	CodeDBInUse         = "db_in_use"        // an audit or another process reads the database
	CodeClockAhead      = "clock_ahead"      // the clock of this computer may be wrong
)

// CodedError is a failure that the page can explain. Err stays the text for API clients.
type CodedError struct {
	Code string
	Err  error
}

func (e *CodedError) Error() string { return e.Err.Error() }
func (e *CodedError) Unwrap() error { return e.Err }

func errorCode(err error) string {
	var coded *CodedError
	switch {
	case errors.As(err, &coded):
		return coded.Code
	case errors.Is(err, ErrChatBusy):
		return CodeBusy
	default:
		return ""
	}
}

// writeCodedError writes {"error", "code"}. Without a code the page shows a general line.
func (s *Server) writeCodedError(w http.ResponseWriter, status int, err error) {
	body := map[string]string{"error": cleanSafeProse(err.Error())}
	if code := errorCode(err); code != "" {
		body["code"] = code
	}
	s.writeJSON(w, status, body)
}
