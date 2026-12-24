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
	"behind_proxy":      "The site {name} in {file} passes visitors on to it. Closing its port does not change that.",

	// Whose SSH keys these are, see accounts.go.
	"trust_github":  "Is the key you log in with on GitHub? Then register your user name: kyuu init --non-interactive --github-user <name>",
	"trust_list":    "If it is not, log in to the host and list the keys: {command}",
	"trust_key":     "Register your key, and those of people you know, by the SHA256 fingerprint: kyuu init --non-interactive --trusted-key <fingerprint>",
	"trust_rest":    "Run kyuu audit again. It lists the keys that nobody registered, with the commands that remove them.",
	"own_key":       "Look up the fingerprint of your own key on your computer: ssh-keygen -lf ~/.ssh/id_ed25519.pub",
	"own_key_named": "If the commands name it, do not run them. Register the key: kyuu init --non-interactive --trusted-key <fingerprint>",

	// Updates of packages and of what programs bring along, see updates.go.
	"no_undo":              "The old version cannot be brought back.",
	"services_restart":     "Restarted, and unreachable for a few seconds: {services}",
	"restart_server":       "Restart the server. Programs that run now use the old version until then.",
	"restart_for":          "Restart the server when it suits you. These use the old version until then: {services}",
	"containers_stop":      "Docker restarts, and these containers stop with it: {containers}",
	"containers_start":     "Start the containers that do not come back by themselves: {command}",
	"second_login":         "Leave this window open. Check in another one that you can still log in: {login}",
	"sshd_broken":          "The settings of sshd have an error: {error}. The update restarts sshd, and after that nobody can log in. Correct the error, then run kyuu audit again.",
	"held_apt":             "This server holds {packages} back from updates. Release them, then run kyuu audit again: {command}",
	"held_dnf":             "This server holds {packages} back from updates. Delete the entry in /etc/dnf/plugins/versionlock.list, or under excludepkgs in /etc/dnf/dnf.conf, then run kyuu audit again.",
	"not_offered":          "{package} is fixed in {fixed}. The package sources of this server have {offered} at most. Add the source of the security updates in /etc/apt, or move to a release that still gets updates, then run kyuu audit again.",
	"kernel_waits":         "The fixed kernel {version} is installed. The server uses it after a restart.",
	"no_fix_yet":           "There is no fixed version of {package} yet. Until there is one, close port {port} to the internet.",
	"image_update":         "{package} runs in the container {name}. Where the container is defined, set the image to version {fixed} or later, then create the container again.",
	"update_by_hand":       "Update {package} to {fixed} or later the way it was installed.",
	"undo_dependency":      "The undo installs {package} {installed} again and needs the same restart. {manifest} and other packages can differ from before.",
	"major_change":         "{package} goes from {installed} to {fixed}, a new major version. The program may need changes.",
	"rebuild_app":          "Build the program in {dir} again.",
	"restart_app":          "Restart the program that runs from {dir}. It uses the old version until then.",
	"restart_app_services": "Restart what runs from {dir}. It uses the old version until then: {command}",
	"source_too":           "If {dir} is deployed from a repository, make the same change there. Otherwise the next deployment brings the old version back.",
	"dependency_by_hand":   "Set {package} to {fixed} or later in {manifest}. Install or build the program again, then restart it.",
	"no_fixed_dependency":  "There is no fixed version of {package} yet, and attackers use the hole. If the program works without it, take it out of {manifest}.",
	"malicious_package":    "{package} {installed} contains malicious code. Take it out of {manifest} or set another version, then install again. Change every password and key that the program can read.",
	"pip_conflict":         "If another package in {manifest} does not accept the new version, pip reports a conflict and changes nothing. Raise the version of that package first, then run the command again.",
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
