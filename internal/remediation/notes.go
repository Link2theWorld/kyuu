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

	// Whose SSH keys these are, see accounts.go.
	"trust_github":  "Is the key you log in with on GitHub? Then register your user name: kyuu init --non-interactive --github-user <name>",
	"trust_list":    "If it is not, log in to the host and list the keys: {command}",
	"trust_key":     "Register your key, and those of people you know, by the SHA256 fingerprint: kyuu init --non-interactive --trusted-key <fingerprint>",
	"trust_rest":    "Run kyuu audit again. It lists the keys that nobody registered, with the commands that remove them.",
	"own_key":       "Look up the fingerprint of your own key on your computer: ssh-keygen -lf ~/.ssh/id_ed25519.pub",
	"own_key_named": "If the commands name it, do not run them. Register the key: kyuu init --non-interactive --trusted-key <fingerprint>",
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
