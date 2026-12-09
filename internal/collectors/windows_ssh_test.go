package collectors_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestWindowsCollectScriptMatchesRepository(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "kyuu-windows-collect.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != collectors.WindowsCollectScript() {
		t.Fatal("internal/collectors/windows_collect.ps1 differs from scripts/kyuu-windows-collect.ps1; copy the script")
	}
}

func TestWindowsBootstrapDecodesToScript(t *testing.T) {
	boot := collectors.WindowsBootstrap()
	lines := strings.Split(strings.TrimSuffix(boot, "\n"), "\n")
	// The analysis cache path is set only on Windows: elsewhere 'nul' names a file in the working
	// directory. Windows PowerShell 5.1 has no $IsWindows.
	if len(lines) < 4 || lines[0] != "if([Environment]::OSVersion.Platform -eq 'Win32NT'){$env:PSModuleAnalysisCachePath='nul'}" || lines[1] != "$k=''" {
		t.Fatalf("unexpected bootstrap head: %q", lines[:min(len(lines), 2)])
	}
	if !strings.HasPrefix(lines[len(lines)-1], "& ([scriptblock]::Create(") {
		t.Fatalf("unexpected bootstrap tail: %q", lines[len(lines)-1])
	}
	var enc strings.Builder
	for _, l := range lines[2 : len(lines)-1] {
		if !strings.HasPrefix(l, "$k+='") || !strings.HasSuffix(l, "'") || len(l) > 3010 {
			t.Fatalf("bad chunk line (%d bytes): %.40q", len(l), l)
		}
		enc.WriteString(l[5 : len(l)-1])
	}
	dec, err := base64.StdEncoding.DecodeString(enc.String())
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != collectors.WindowsCollectScript() {
		t.Fatal("bootstrap does not decode to the collector script")
	}
}

// The collector runs on the target, so it must stay read-only: no cmdlets or .NET calls
// that write files, the registry, services, or start processes.
func TestWindowsCollectScriptReadOnly(t *testing.T) {
	script := collectors.WindowsCollectScript()
	for i, r := range script {
		if r >= utf8.RuneSelf {
			t.Fatalf("non-ASCII character %q at byte %d", r, i)
		}
	}
	lower := strings.ToLower(script)
	for _, bad := range []string{
		"set-content", "add-content", "out-file", "new-item", "remove-item", "move-item", "copy-item",
		"rename-item", "set-item", "clear-item", "new-itemproperty", "set-itemproperty", "remove-itemproperty",
		"set-acl", "start-process", "stop-process", "start-service", "stop-service", "set-service",
		"restart-service", "new-service", "invoke-expression", "iex ", "invoke-webrequest", "invoke-restmethod",
		"start-job", "register-scheduledtask", "set-scheduledtask", "unregister-scheduledtask", "new-netfirewallrule",
		"set-netfirewall", "set-mppreference", "add-mppreference", "set-smbserverconfiguration", "enable-psremoting",
		"set-executionpolicy", "new-localuser", "add-localgroupmember", "export-", "tee-object", "start-transcript",
		"writealltext", "writeallbytes", "appendalltext", "file]::create", "file]::delete", "openwrite",
		"fileaccess]::write", "fileaccess]::readwrite", "filemode]::create", "filemode]::append",
		"filemode]::truncate", "filemode]::opencreate", "streamwriter", "registry]::setvalue", ".setvalue(", "createsubkey", "deletesubkey", "deletevalue",
		"net.webclient", "downloadstring", "downloadfile", "system.net.sockets", "diagnostics.process]::start",
		"invoke-command", "new-pssession", "invoke-wmimethod", "invoke-cimmethod", "set-wmiinstance", "set-ciminstance",
		"new-ciminstance", "remove-ciminstance", "set-localuser", "> $", ">> ", "| out-null",
	} {
		if strings.Contains(lower, bad) {
			t.Errorf("collector contains write or exec construct %q", bad)
		}
	}
	for _, line := range strings.Split(lower, "\n") {
		if strings.Contains(line, "file]::open(") && !strings.Contains(line, "[system.io.filemode]::open, [system.io.fileaccess]::read,") {
			t.Errorf("file opened without FileMode.Open/FileAccess.Read: %s", strings.TrimSpace(line))
		}
	}
}

// The onboarding script cannot run here; check what the Go side relies on: the install path
// of the forced-command collector, explicit choices without defaults, and -WhatIf support.
func TestWindowsTargetInitScript(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "kyuu-target-init.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	for i, r := range script {
		if r >= utf8.RuneSelf {
			t.Fatalf("non-ASCII character %q at byte %d", r, i)
		}
	}
	dir, file := filepath.Split(strings.ReplaceAll(collectors.WindowsForcedCommandScript, `\`, "/"))
	if dir != "C:/ProgramData/KYUU/" {
		t.Fatalf("unexpected forced-command path %q", collectors.WindowsForcedCommandScript)
	}
	for _, want := range []string{
		"[CmdletBinding(SupportsShouldProcess = $true)]",
		"[Parameter(Mandatory = $true)]\n    [ValidateSet('Standard', 'Administrator')]\n    [string]$Access,",
		"[Parameter(Mandatory = $true)]\n    [ValidateSet('Stream', 'ForceCommand')]\n    [string]$Transport,",
		"$KyuuDir = Join-Path $env:ProgramData 'KYUU'",
		"$CollectorDest = Join-Path $KyuuDir '" + file + "'",
		"ForceCommand powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ",
		"AuthorizedKeysFile __PROGRAMDATA__/KYUU/authorized_keys",
		"$keyOptions = 'restrict'",
		"& $sshdExe -t -f $candidate",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("kyuu-target-init.ps1 lacks %q", want)
		}
	}
	for _, bad := range []string{"ConvertFrom-SecureString", "Write-Host", "Invoke-Expression", "-NoPassword"} {
		if strings.Contains(script, bad) {
			t.Errorf("kyuu-target-init.ps1 contains %q", bad)
		}
	}
}

type winTestSSHServer struct {
	addr     string
	hostKey  ssh.PublicKey
	mu       sync.Mutex
	commands []string
	stdin    [][]byte
}

// startWindowsTestSSHServer runs an in-process SSH server announcing serverVersion. Exec
// requests are answered by respond(command, stdin).
func startWindowsTestSSHServer(t *testing.T, serverVersion string, clientKey ssh.PublicKey, respond func(cmd string, stdin []byte) []byte) *winTestSSHServer {
	t.Helper()
	hostSigner, _ := generateTestEd25519SSHKey(t)
	cfg := &ssh.ServerConfig{
		ServerVersion: serverVersion,
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &winTestSSHServer{addr: ln.Addr().String(), hostKey: hostSigner.PublicKey()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, in, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range in {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							stdin, _ := io.ReadAll(io.LimitReader(ch, 8<<20))
							srv.mu.Lock()
							srv.commands = append(srv.commands, payload.Command)
							srv.stdin = append(srv.stdin, stdin)
							srv.mu.Unlock()
							_, _ = ch.Write(respond(payload.Command, stdin))
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}(c)
		}
	}()
	return srv
}

func TestSSHCollectorWindowsTargets(t *testing.T) {
	root := repoRoot(t)
	winOut, err := os.ReadFile(filepath.Join(root, "demo", "windows_fixtures", "win-01", "collector_output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	linuxOut, err := os.ReadFile(filepath.Join(root, "demo", "fixtures", "host-01", "collector_output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, clientPEM := generateTestEd25519SSHKey(t)
	vault := fastTestVault(t)
	if err := vault.Set("win-key", clientPEM); err != nil {
		t.Fatal(err)
	}
	respond := func(cmd string, stdin []byte) []byte {
		if cmd == collectors.WindowsCollectorCommand && string(stdin) == collectors.WindowsBootstrap() {
			return winOut
		}
		if cmd == collectors.DefaultSSHCollectorCommand {
			return linuxOut
		}
		return []byte("unexpected request\n")
	}

	for _, tc := range []struct {
		name, serverVersion, platform string
		wantWindows                   bool
	}{
		{"auto windows server", "SSH-2.0-OpenSSH_for_Windows_9.5", "", true},
		{"explicit windows", "SSH-2.0-OpenSSH_9.6", "windows", true},
		{"explicit linux on windows server", "SSH-2.0-OpenSSH_for_Windows_9.5", "linux", false},
		{"auto linux server", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startWindowsTestSSHServer(t, tc.serverVersion, clientSigner.PublicKey(), respond)
			host, portStr, _ := net.SplitHostPort(srv.addr)
			port, _ := strconv.Atoi(portStr)
			col := collectors.NewSSHCollector(vault)
			col.HostKeyCallback = ssh.FixedHostKey(srv.hostKey)
			facts, err := col.Collect(context.Background(), core.TargetConfig{
				ID: "win-a", Type: core.TargetTypeSSH, Host: host, SSHPort: port,
				SSHUser: "kyuu-ro", PrivateKeyVaultRef: "win-key", Platform: tc.platform,
			})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			srv.mu.Lock()
			defer srv.mu.Unlock()
			if len(srv.commands) != 1 {
				t.Fatalf("exec requests = %v", srv.commands)
			}
			wantCmd := collectors.DefaultSSHCollectorCommand
			if tc.wantWindows {
				wantCmd = collectors.WindowsCollectorCommand
			}
			if srv.commands[0] != wantCmd {
				t.Fatalf("command = %q, want %q", srv.commands[0], wantCmd)
			}
			if tc.wantWindows != (string(srv.stdin[0]) == collectors.WindowsBootstrap()) {
				t.Fatalf("stdin bootstrap sent = %v, want %v", !tc.wantWindows, tc.wantWindows)
			}
			eval := core.NewEvalContext(facts, nil, facts[0].CollectedAt)
			if got := len(eval.FactsOfKind(collectors.FactWindowsCollection)) == 1; got != tc.wantWindows {
				t.Fatalf("windows facts = %v, want %v", got, tc.wantWindows)
			}
		})
	}

	_, err = collectors.NewSSHCollector(vault).Collect(context.Background(), core.TargetConfig{
		ID: "bad", Type: core.TargetTypeSSH, Host: "192.0.2.10", PrivateKeyVaultRef: "win-key", Platform: "solaris",
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported target platform") {
		t.Fatalf("invalid platform: %v", err)
	}
}

func TestPlatformSelection(t *testing.T) {
	for _, tc := range []struct {
		platform, version string
		want, err         bool
	}{
		{"", "SSH-2.0-OpenSSH_for_Windows_8.1", true, false},
		{" Windows ", "SSH-2.0-OpenSSH_9.6", true, false},
		{"", "SSH-2.0-OpenSSH_9.6", false, false},
		{"LINUX", "SSH-2.0-OpenSSH_for_Windows_9.5", false, false},
		{"win", "", false, true},
	} {
		got, err := core.UseWindowsCollector(tc.platform, tc.version)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("UseWindowsCollector(%q, %q) = %v, %v", tc.platform, tc.version, got, err)
		}
	}
}
