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
	"only_over_ssh":     "Afterwards it opens only over SSH. Run this on your computer first and keep it running: {command}",
	"local_address":     "In the address you use for it, put 127.0.0.1 in place of the IP or domain. Go on when it opens.",
	"need_ssh":          "SSH does not run on this server, so port {port} may be the only way in. Set SSH up and log in over it, then run kyuu audit again.",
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

	// Secrets in files, see secrets.go.
	"env_in_git":          "{file} is part of the repository {repo}. Where you work on the repository, take it out and push that: {command}",
	"env_in_git_pull":     "Pulling this change deletes the file. On this host, pull it in {repo} like this to keep the file: {command}",
	"env_in_git_first":    "{file} is in the repository as well. Take it out first, then run kyuu audit again: {command}",
	"git_has_another":     "The repository has another version of {file}. Change the values that are the same in both: {keys}",
	"git_history":         "The history of {repo} and its other copies still hold the old values. Change them: {keys}",
	"secret_in_code":      "Take these values out of {file} in the repository and let the program read them from its environment: {keys}. The history of the repository still holds them, so change them as well.",
	"host_file":           "Every account of this host can read {file}, which holds {keys}. Put the group of the program that uses it in place of GROUP: {command}",
	"platform_directory":  "The platform writes the files in {directory} again and again, so the change closes the directory and not the file.",
	"platform_in_use":     "These work inside {directory}, so it cannot be closed: {accounts}. Move them out, then run kyuu audit again.",
	"k3s_writes_file":     "k3s writes {file} again at every start, with the mode from its settings. Take write-kubeconfig-mode out of /etc/rancher/k3s/config.yaml and out of the k3s service, restart k3s, then close the file: {command}",
	"readers_unknown":     "The audit did not read which programs use {file}. Set up its login on this host again: run kyuu init --ssh-key-only and do the first two steps it lists. Then run kyuu audit again.",
	"no_common_group":     "These need {file}, and no group has all of them: {accounts}. Put them into one group and restart their programs, then run kyuu audit again.",
	"still_read":          "These go on reading {file} through its group: {accounts}",
	"need_compose":        "The commands need docker compose. Install its plugin, then run kyuu audit again.",
	"other_env_file":      "docker compose reads {file} here, not the .env beside the Compose file. Move these values into that file by hand, and write a reference such as $NAME in their place: {keys}",
	"env_file_shared":     "Containers that get all of {file} through env_file also get these values at their next start.",
	"commit_files":        "The values are in {file} now. In {repo}, commit {files} and push. Other copies of the repository need a .env of their own.",
	"was_public":          "Until now, visitors could download the file from {url}. Change every password and key in it.",
	"change_in_database":  "{name} keeps its password in the database. Open it with {command} and change the password with {input}",
	"start_with_compose":  "Then write the new values in place of the old ones and start the containers with them: {command}",
	"start_with_run":      "Then stop {name}: {command}. Type its docker run command again with the new value and with --volumes-from {old}, which keeps the data.",
	"old_still_works":     "Try the old password afterwards. If {name} still takes the old one, it has stored it in its own data: change it there as well.",
	"default_in_use":      "{name} uses a password that manuals and sample files print. Think of a new one for {keys}.",
	"gateway_default_key": "The master key in {file} is the one from the manual of the gateway. Write a new one there and into every program that uses it, then restart the gateway.",
	"ai_service_reads":    "{service} can read {file}, and port {port} is open to the internet. Close the port, or run it as an account that cannot read the file.",
	"undo_inherits":       "The undo gives {file} the permissions of its folder.",
	"windows_by_hand":     "Open the properties of {file}, then Security, and take the read permission away from Users and Everyone.",
	"site_in_image":       "The container {name} hands out {url}, and the settings of its web server are part of the image. Add this to them, build the image again and start the container from it: {rule}",
	"site_by_hand":        "The settings in {config} hand out {url}. Add this to the block that does, then reload the web server: {rule}",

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
	"live_look_at_file":   "Open {file} in a browser. If it shows no passwords or keys, there is nothing to do.",
	"live_hide_file":      "Otherwise move the file out of the folder of the website first. If it has to stay there, let the web server refuse it.",
	"live_replace_all":    "Then replace all passwords and keys in it. Others may have them by now.",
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

	// Web servers, see web.go.
	"web_others":          "Accounts other than root can change what {name} reads or runs: {paths}. The commands would run it as root. Let only root change these, then run kyuu audit again.",
	"default_chosen":      "The website that begins in line {line} of {file} answers visitors who name none, because default_server stands there. Take this word out, then run kyuu audit again.",
	"default_unnamed":     "The website that begins in line {line} of {file} has no name in its settings, so the change would shut its visitors out. Write its names behind server_name there, then run kyuu audit again. Its certificate is for {names}.",
	"default_lone":        "The certificate is also for {lone}, and no website has this name. Its visitors get the website that begins in line {line} of {file}, and the change would shut them out. Write the name behind server_name there, then run kyuu audit again.",
	"default_turns_away":  "The website that begins in line {line} of {file} turns visitors away who name none, but shows them the certificate for {names} first. Write this into it, then reload nginx: ssl_reject_handshake on;",
	"default_certificate": "The website that begins in line {line} of {file} turns visitors away who name none, but shows them the certificate for {names} first. Make one without a name: {command}. Write {certificate} behind ssl_certificate and behind ssl_certificate_key there, then reload nginx.",
	"default_wildcard":    "The certificate is for every name under {wildcards}. From then on, nginx only answers those that a website has behind server_name: {names}",
	"default_by_address":  "Programs that open a website by the address of the server and not by its name get no answer any more.",
	"default_by_hand":     "Give the web server on port {port} one more website, for visitors who name none: with a certificate that holds none of your names, and without pages. nginx takes the one with default_server behind listen, Apache the first one in its settings. Caddy needs none: write the names of your website there when it only has a port.",
	"nginx_too_old":       "The nginx in {name} shows everybody a certificate, because it is older than 1.19.4. Create the container again from a newer image, then run kyuu audit again.",
	"version_by_hand":     "Write this into the settings of {name}, then reload it: {rule}",

	// Panels and databases behind a web server, see routes.go.
	"route_closes":     "Afterwards {url} opens only from private networks, such as a VPN. Everybody else is refused, also programs that call it, such as webhooks.",
	"route_closes_all": "Afterwards {url} refuses everybody, also programs that call it, such as webhooks. The web server cannot tell private networks from strangers.",
	"route_ssh_first":  "Run this on your computer first and keep it running: {command}. Go on when {name} opens at {address}.",
	"route_over_ssh":   "To open {name} from your computer, keep this running: {command}. Its address is {address} then.",
	"route_check":      "Open {url} on a phone without Wi-Fi. It has to refuse you. If it still opens, a server in front passes visitors on: refuse them there.",
	"route_by_hand":    "The settings in {file} pass visitors of {url} on to {name}. Add this at the top of the block that does, then reload the web server: {rule}",
	"route_in_image":   "The web server in the container {container} passes visitors of {url} on, and its settings are part of the image. Add this at the top of the block that does, build the image again and start the container from it: {rule}",
	"route_traefik":    "Traefik passes visitors of {url} on to {name}. Give its router a middleware of the kind ipAllowList, before Traefik 2.11 ipWhiteList, with these networks: {networks}",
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
