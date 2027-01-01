package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

const (
	sshConfigFile = "~/.ssh/config"

	maxSSHNames    = 500
	maxSSHIncludes = 64
	sshAsksAtOnce  = 8
	sshAskLimit    = 5 * time.Second
)

// sshName is what KYUU takes as the name of a server in the SSH settings. It also becomes its name in kyuu.yaml.
var sshName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`)

// codeHosts are names in the SSH settings that lead to no server of the person.
var codeHosts = []string{"github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com", "codeberg.org", "gitee.com", "ssh.github.com", "altssh.gitlab.com"}

// sshNames lists the names behind "Host" in the SSH settings at path and in the files that they include. Patterns are left
// out: they stand for no single server.
func sshNames(path string) []string {
	var names []string
	files := 0
	var read func(path string)
	read = func(path string) {
		if files++; files > maxSSHIncludes {
			return
		}
		raw, err := readFileLimit(path, 1<<20)
		if err != nil {
			return
		}
		for line := range strings.Lines(string(raw)) {
			words := sshWords(line)
			if len(words) < 2 {
				continue
			}
			switch strings.ToLower(words[0]) {
			case "host":
				for _, name := range words[1:] {
					if sshName.MatchString(name) && len(names) < maxSSHNames {
						names = appendUniqueString(names, name)
					}
				}
			case "include":
				for _, pattern := range words[1:] {
					if pattern = collectors.ExpandHome(pattern); !filepath.IsAbs(pattern) {
						pattern = filepath.Join(filepath.Dir(collectors.ExpandHome(sshConfigFile)), pattern)
					}
					found, _ := filepath.Glob(pattern)
					for _, file := range found {
						read(file)
					}
				}
			}
		}
	}
	read(path)
	return names
}

// sshWords splits a line of the SSH settings: a keyword, a space or "=", and words that can stand in quotes.
func sshWords(line string) []string {
	var words []string
	line = strings.TrimSpace(line)
	for line != "" && line[0] != '#' {
		var word string
		if line[0] == '"' {
			word, line, _ = strings.Cut(line[1:], `"`)
		} else {
			end := strings.IndexAny(line, " \t\"")
			if eq := strings.IndexByte(line, '='); len(words) == 0 && eq >= 0 && (end < 0 || eq < end) {
				end = eq
			}
			if end < 0 {
				end = len(line)
			}
			word, line = line[:end], line[end:]
		}
		words = append(words, word)
		if line = strings.TrimLeft(line, " \t"); len(words) == 1 {
			line = strings.TrimLeft(strings.TrimPrefix(line, "="), " \t")
		}
	}
	return words
}

// sshSettings asks ssh what it would do for a name. It knows best: the settings have patterns, conditions and defaults.
func sshSettings(ctx context.Context, name string) (map[string][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, sshAskLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-G", name)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	settings := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		key, value, _ := strings.Cut(sc.Text(), " ")
		key = strings.ToLower(key)
		settings[key] = append(settings[key], value)
	}
	return settings, sc.Err()
}

// findServer turns the settings for a name into a server. ok is false for what is none.
func findServer(name string, settings map[string][]string) (s dashboard.FoundServer, ok bool) {
	first := func(key string) string {
		if v := settings[key]; len(v) > 0 && v[0] != "none" {
			return v[0]
		}
		return ""
	}
	s = dashboard.FoundServer{Name: name, Host: strings.ToLower(first("hostname")), Login: first("user")}
	s.Port, _ = strconv.Atoi(first("port"))
	if s.Port = cmp.Or(s.Port, 22); s.Login == "git" || slices.Contains(codeHosts, s.Host) {
		return s, false
	}
	// Without a key in the settings, ssh lists the usual ones.
	if keys := settings["identityfile"]; len(keys) == 1 {
		if _, err := os.Stat(collectors.ExpandHome(keys[0])); err == nil {
			s.KeyFile = collectors.ExpandHome(keys[0])
		}
	}
	switch {
	case first("proxyjump") != "" || first("proxycommand") != "":
		s.No = "jump"
	case net.ParseIP(s.Host) == nil && !hostName.MatchString(s.Host), !loginName.MatchString(s.Login), s.Port < 1 || s.Port > 65535:
		s.No = "address"
	}
	return s, true
}

// findServers lists the servers in the SSH settings of the person, in their order. configured are those of kyuu.yaml.
func findServers(ctx context.Context, configured []core.TargetConfig) []dashboard.FoundServer {
	names := sshNames(collectors.ExpandHome(sshConfigFile))
	found := make([]dashboard.FoundServer, len(names))
	gate := make(chan struct{}, sshAsksAtOnce)
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			gate <- struct{}{}
			defer func() { <-gate }()
			settings, err := sshSettings(ctx, name)
			if err != nil {
				return
			}
			if s, ok := findServer(name, settings); ok {
				if slices.ContainsFunc(configured, (&pendingServer{PendingServer: dashboard.PendingServer{Host: s.Host, Port: s.Port}}).is) {
					s.No = "connected"
				}
				found[i] = s
			}
		})
	}
	wg.Wait()
	return slices.DeleteFunc(found, func(s dashboard.FoundServer) bool { return s.Name == "" })
}
