package app

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Where the command of an InitStep runs.
const (
	StepOnKYUU   = "kyuu"
	StepOnServer = "server"
)

// InitStep is one command of the setup that follows kyuu init.
type InitStep struct {
	Title   string
	Target  string // target ID; empty when the command covers all targets
	RunOn   string // StepOnKYUU or StepOnServer
	Command string
}

// prepareOnboarding exports the onboarding scripts and the public key, and lists the steps that remain.
// keys and logins are by target ID, see initNextSteps.
func (r *InitResult) prepareOnboarding(g GlobalOptions, cfg *core.Config, keys map[string]sshKey, logins map[string]string, scriptDir string) error {
	scriptDir = strings.TrimSpace(scriptDir)
	if scriptDir == "" {
		scriptDir = filepath.Join(filepath.Dir(cfg.Storage.VaultPath), "scripts")
	}
	var err error
	if r.TargetInitScriptPath, r.CollectorScriptPath, err = WriteTargetOnboardingScripts(scriptDir); err != nil {
		return err
	}
	for _, t := range cfg.Targets {
		key, ok := keys[t.ID]
		if !ok {
			continue
		}
		if r.SSHPublicKeyPath, err = writeSSHPublicKey(cfg.Storage.VaultPath, key); err != nil {
			return err
		}
		r.SSHKeySource, r.SSHPublicKey = key.source, key.authorizedKey()
		if key.source == SSHKeyImported {
			r.SSHKeyPath = key.name
		}
		break
	}
	r.NextSteps = initNextSteps(g, cfg, keys, logins, scriptDir)
	return nil
}

func (r InitResult) printSSHKey(out io.Writer) {
	state := map[string]string{
		SSHKeyGenerated: "generated, private key only in the encrypted vault",
		SSHKeyImported:  "copied from " + r.SSHKeyPath + " into the encrypted vault",
		SSHKeyStored:    "already in the encrypted vault",
	}[r.SSHKeySource]
	if state == "" {
		return
	}
	_, _ = fmt.Fprintf(out, "   SSH key         %s\n", state)
	_, _ = fmt.Fprintf(out, "   Public key      %s\n", r.SSHPublicKeyPath)
	_, _ = fmt.Fprintf(out, "                   %s\n", r.SSHPublicKey)
}

// initNextSteps returns the commands that set up the targets in keys and run the first audit, step by
// step for all targets. logins are the accounts the operator logs in with, where known. The options
// follow scripts/kyuu-target-init.sh and scripts/kyuu-target-init.ps1.
func initNextSteps(g GlobalOptions, cfg *core.Config, keys map[string]sshKey, logins map[string]string, scriptDir string) []InitStep {
	const (
		copyScripts = iota
		runScript
		allowKey
		recordHostKey
		showRecorded
		showOnServer
		firstAudit
		phases
	)
	var steps [phases][]InitStep
	for _, t := range cfg.Targets {
		key, ok := keys[t.ID]
		if !ok {
			continue
		}
		add := func(phase int, runOn, title, command string) {
			steps[phase] = append(steps[phase], InitStep{Title: title, Target: t.ID, RunOn: runOn, Command: command})
		}
		host, port := firstNonEmpty(t.Host, t.PublicIP), t.SSHPort
		if port <= 0 {
			port = 22
		}
		sshPort, scpPort, knownHostsEntry := "", "", host
		if port != 22 {
			sshPort, scpPort = fmt.Sprintf(" -p %d", port), fmt.Sprintf(" -P %d", port)
			knownHostsEntry = fmt.Sprintf("[%s]:%d", host, port)
		}
		scp := func(login string, files ...string) string {
			command := "scp" + scpPort
			for _, name := range files {
				command += " " + shellArg(filepath.Join(scriptDir, name))
			}
			if strings.Contains(host, ":") {
				return command + " " + shellArg(login+"@["+host+"]:")
			}
			return command + " " + shellArg(login+"@"+host+":")
		}

		recordedTitle := "Show the recorded fingerprints"
		if isWindowsTarget(t) {
			add(copyScripts, StepOnKYUU, "Copy the two scripts to the Windows server. Replace Administrator if you log in there as another user",
				scp("Administrator", windowsInitScriptName, windowsCollectScriptName))
			add(runScript, StepOnServer, "Run the onboarding script in an elevated PowerShell on the Windows server. README.md lists the other -Access and -Transport values under Onboard Windows hosts",
				fmt.Sprintf(`powershell.exe -ExecutionPolicy Bypass -File "$HOME\%s" -Access Standard -Transport ForceCommand -PublicKey "%s"`, windowsInitScriptName, key.authorizedKey()))
			recordedTitle += ". One of them must be the host key the onboarding script printed"
		} else {
			account := firstNonEmpty(t.SSHUser, collectors.DefaultSSHCollectorUser)
			copyTitle, runTitle := "Copy the three scripts to the server", "Run the onboarding script on the server"
			login, sudo := logins[t.ID], "sudo "
			if login == "" && account != collectors.DefaultSSHCollectorUser {
				login = account
			}
			if login == "" {
				login = "root"
				copyTitle += ". Replace root if you log in there as another user"
				runTitle += ". As another user, put sudo before sh"
			}
			if login == "root" {
				sudo = ""
			}
			add(copyScripts, StepOnKYUU, copyTitle, scp(login, targetInitScriptName, collectScriptName, lookScriptName))
			add(runScript, StepOnKYUU, runTitle,
				fmt.Sprintf(`ssh -t%s %s "%ssh %s --pubkey '%s'"`, sshPort, shellArg(login+"@"+host), sudo, targetInitScriptName, key.authorizedKey()))
			if account != collectors.DefaultSSHCollectorUser {
				add(allowKey, StepOnKYUU, "Allow the key for "+account+", the account KYUU logs in with",
					fmt.Sprintf(`ssh%s %s "umask 077; mkdir -p .ssh; printf '\n%%s\n' '%s' >> .ssh/authorized_keys"`, sshPort, shellArg(account+"@"+host), key.authorizedKey()))
			}
			add(showOnServer, StepOnServer, "Run this on the server. The SHA256 fingerprints must be the same",
				`for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done`)
		}

		knownHosts := resolveKnownHostsPath(t.KnownHostsPath)
		record := fmt.Sprintf("ssh-keyscan -p %d %s >> %s", port, shellArg(host), shellArg(knownHosts))
		if _, err := os.Stat(filepath.Dir(knownHosts)); os.IsNotExist(err) {
			record = "mkdir -p " + shellArg(filepath.Dir(knownHosts)) + " && " + record
		}
		add(recordHostKey, StepOnKYUU, "Record the host key of the server", record)
		show := "ssh-keygen -l -F " + shellArg(knownHostsEntry)
		if knownHosts != resolveKnownHostsPath("") {
			show += " -f " + shellArg(knownHosts)
		}
		add(showRecorded, StepOnKYUU, recordedTitle, show)
	}
	if hasAuditSources(cfg) {
		steps[firstAudit] = []InitStep{{Title: "Run the first audit", RunOn: StepOnKYUU, Command: g.commandLine("audit")}}
	}

	all := []InitStep{}
	for _, s := range steps {
		all = append(all, s...)
	}
	return all
}

// printInitSteps prints the steps numbered by title, each command on its own line.
func printInitSteps(out io.Writer, steps []InitStep) {
	if len(steps) == 0 {
		return
	}
	_, _ = fmt.Fprintf(out, "\n Next steps\n")
	number, last := 0, InitStep{}
	for _, s := range steps {
		if s.Title != last.Title {
			number++
			_, _ = fmt.Fprintf(out, "   %d. %s\n", number, s.Title)
		}
		if s.Title != last.Title || s.Command != last.Command {
			_, _ = fmt.Fprintf(out, "      %s\n", s.Command)
		}
		last = s
	}
}
