package remediation

import (
	"maps"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// notes holds the sentences of plans by code. internal/dashboard/assets/notes.js translates them.
var notes = map[string]string{
	"no_access":         "The commands depend on the host. Add it with kyuu init, then run kyuu audit.",
	"need_systemd":      "The commands need systemd, which this host does not run.",
	"old_collector":     "Update the collector on this host first: run kyuu init --ssh-key-only and do the first two steps it lists. Then run kyuu audit again.",
	"services_unread":   "The audit did not read the services of this host. Run kyuu audit again.",
	"ssh_port":          "Administrators log in on port {port}, so it stays open.",
	"need_tunnel":       "Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port {port} locks you out.",
	"login_over_tunnel": "Log in over the tunnel first: {login}",
	"need_key":          "No administrator can log in with a key. Create one on your computer and add it to the server, then run kyuu audit again: {command}",
	"keys_off":          "sshd refuses keys. Remove the line PubkeyAuthentication no from its settings, reload it, then run kyuu audit again.",
	"auth_methods":      "AuthenticationMethods of sshd is {methods}. Put publickey into every list of it, reload sshd, then run kyuu audit again.",
	"login_with_key":    "Check from your computer that the key gets you in: {login}",
	"loses_login":       "These accounts have no key and can no longer log in over SSH: {accounts}",
	"match_blocks":      "Match blocks in the settings of sshd can still allow passwords for some logins: {count}. The change does not cover them.",
	"kyuu_over_tunnel":  "kyuu logs in to {old}. Set the host to {new} in kyuu.yaml.",
	"clients_cut_off":   "Connected to port {port} over the internet now, and cut off by the change: {clients}",
	"over_ssh":          "To use port {port} from your computer, keep this running: {command}",
	"cloudflare_only":   "Cloudflare goes on reaching port {port}. Other addresses on the internet do not.",
	"tried":             "Tried on {systems}",
	"not_tried":         "Not tried on {system}",
	"starts_again":      "The commands create {names} again from the Compose file. Files inside that are in no volume are lost, and other changes in that file take effect as well.",
	"cuts_logins":       "Logins that go through {names} break off while the commands run.",
	"keeps_rights":      "Kept, because it is in use now: {rights}",
	"needs_devices":     "From then on the container only starts while these devices are there: {devices}",
	"lost_rights":       "If something in {names} stops working, run the undo command.",
	"read_only":         "{name} can still read {paths}, but no longer write there.",
	"uses_docker":       "{name} controls Docker through {path}, and with it the server, also when the mount is read-only. Put a proxy between them that lets only the requests through it needs, such as docker-socket-proxy. If it needs none, take the mount out.",
	"runs_containers":   "{name} runs containers of its own and needs control of the server for that. Run it on a server that has nothing else on it.",
	"needs_rights":      "{name} uses {uses}, for which it needs control of the server. Run it on a server that has nothing else on it.",
	"by_panel":          "{name} comes from {panel}, which writes its Compose file. Make the change there and deploy it again.",
	"by_service":        "{name} is created by a service of the system. Make this change in {file}, then run: {command}",
	"create_again":      "{name} does not come from a Compose file. Remove it and create it again with the command that made it, and this change. Files inside that are in no volume are lost.",
	"by_hand":           "The commands cannot make this change to {name}. Make it in {file}, then create the container again from that file.",
	"leave_out":         "Leave out: {options}",
	"add_options":       "Add: {options}",
	"unset_vars":        "The Compose file of {name} takes variables from the shell that started it: {names}. Write them into {file}, then run kyuu audit again.",
	"need_compose":      "The commands need Docker Compose 2, which this host does not have.",
	"no_way_back":       "This cannot be undone: without a login, {name} only works as long as its account has the password it came with.",
	"new_login":         "{name} asks for a login from now on: admin@localhost, with the password that the commands printed.",
	"change_login":      "Then sign in as admin@localhost with the password admin, and change it at once.",
	"new_key":           "{name} asks for a key from now on. The programs that use it need this one: {command}",
	"choose_key":        "Take a key that nobody can guess, such as the output of this command: {command}",
	"key_in_file":       "{name} takes its key from its settings file, where it is sk-1234, the example that everybody knows. Write another one there, such as the output of this command, and restart the container: {command}",
	"starts_programs":   "Whoever opens {name} can start programs in it.",
	"host_only":         "Afterwards only this server can open {name}.",
	"key_in_log":        "If {name} asks for a token, take it from its log: {command}",
	"old_logins":        "Whoever opened {name} before may still be logged in. Another value for WEBUI_SECRET_KEY logs everybody out.",
	"old_accounts":      "Accounts that were made before can still log in. {name} lists them under Admin Panel, Users.",
	"old_keys":          "Other keys that were made before still work. {name} lists them on its page /ui, under Virtual Keys.",
	"behind_proxy":      "The site {name} in {file} passes visitors on to it. Closing its port does not change that.",

	// Who can log in and what they may do, see accounts.go.
	"trust_github":       "Is the key you log in with on GitHub? Then register your user name: kyuu init --non-interactive --github-user <name>",
	"own_keys":           "List the keys of your computer: {command}",
	"trust_key":          "Register {key} if it belongs to you or a colleague: {command}",
	"trust_rest":         "Run kyuu audit again. It lists the keys that nobody registered, with the commands that remove them.",
	"known_key":          "If {key} belongs to you or a colleague, run this, then kyuu audit again: {command}",
	"keys_stay":          "Administrators still log in with these keys: {keys}",
	"logins_stay":        "Administrators still log in with a password: {accounts}",
	"last_way_in":        "No administrator was found who can log in without this key. Add one of your own, then run kyuu audit again: {command}",
	"sshd_unread":        "The settings of sshd could not be read, so nobody knows who can still log in afterwards. This shows the reason: {command}",
	"locked_file":        "The command first unlocks {files}. Attackers lock files so that nobody removes their keys.",
	"key_used":           "Logins that are open stay open until the server restarts. When and from where the key was used: {command}",
	"sudo_asks":          "sudo then asks for the password of {account}. If you do not know it, set one first: {command}",
	"sudo_refused":       "{account} has no password, so it can no longer use sudo.",
	"sudo_scripts":       "Programs that run sudo as {account} by themselves fail, such as deployments.",
	"last_admin":         "{account} has no password, so nobody could become administrator any more. Set one, then run kyuu audit again: {command}",
	"other_admin":        "Log in with another administrator first: {login}",
	"no_other_admin":     "No other administrator was found who can log in. Add one, then run kyuu audit again.",
	"cron_stops":         "Scheduled tasks of {account} stop.",
	"user_services_stop": "Services of {account} do not start with the server any more.",
	"programs_stay":      "Programs of {account} go on running: {programs}. To end them: {command}",

	// What the logs show, see live.go.
	"live_own_change":     "If it was your team, add {client} to auto_defense.ignore_cidrs in kyuu.yaml. KYUU then leaves it out.",
	"live_who_changed":    "Ask your team who changed it.",
	"live_undo_change":    "If it was a stranger, delete the keys, models and tools that were added in the gateway, and replace its master key.",
	"live_shared_address": "An office, a school or a phone network can share one address. See whether the new accounts look like different people.",
	"live_stop_sign_ups":  "If not, disable them and add a captcha to the sign-up form.",
	"live_new_accounts":   "See whether the new accounts look like people.",
	"live_stop_claims":    "If not, disable them and put a captcha before registering and claiming. Blocking does not help: each address came once.",
	"live_two_steps":      "Turn on two-step sign-in for important accounts and add a captcha to the sign-in form.",
	"live_sign_ins":       "Look through the recent sign-ins. If a stranger got into an account, change its password.",
	"live_one_client":     "{n} of 100 requests come from {client}. Stop it if it is a program of yours, or block the address.",
	"live_missing_pages":  "{n} of 100 requests ask for pages that do not exist, which people seldom do.",
	"live_more_visitors":  "See whether an event or a shared link brings the visitors. Then there is nothing to do.",
	"live_protection":     "Turn on the protection of your CDN, which Cloudflare calls Under Attack Mode. Without a CDN, put one in front of the site.",
}

// Notes returns the sentences that plans use, by code.
func Notes() map[string]string { return maps.Clone(notes) }

// note returns the sentence for code. args are pairs of a name and a value: {name} in the sentence becomes the value.
func note(code string, args ...string) core.PlanNote {
	n := core.PlanNote{Code: code, Text: notes[code]}
	for i := 0; i+1 < len(args); i += 2 {
		if n.Args == nil {
			n.Args = map[string]string{}
		}
		n.Args[args[i]] = args[i+1]
		n.Text = strings.ReplaceAll(n.Text, "{"+args[i]+"}", args[i+1])
	}
	return n
}
