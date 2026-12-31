package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

// mintyxPairings returns the keys that the deployer of Mintyx on this computer put on a server when it paired it. It
// notes them, without a secret, in mintyx/myntra_pairings.json. A pairing belongs to the target that shows the same host
// key. What cannot be read is no pairing: its key is reported like any other.
func mintyxPairings(_ context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if target.Type != core.TargetTypeSSH {
		return nil, nil
	}
	dir, err := os.UserConfigDir()
	if runtime.GOOS == "windows" {
		dir = os.Getenv("LOCALAPPDATA")
	}
	if err != nil || dir == "" {
		return nil, nil
	}
	raw, err := readFileLimit(filepath.Join(dir, "mintyx", "myntra_pairings.json"), 1<<20)
	if err != nil {
		return nil, nil
	}
	var noted struct {
		Servers map[string]struct {
			HostKey   string `json:"hostKey"`
			PublicKey string `json:"publicKey"`
		} `json:"servers"`
	}
	if json.Unmarshal(raw, &noted) != nil {
		return nil, nil
	}
	known, err := collectors.LoadKnownHosts(resolveKnownHostsPath(target.KnownHostsPath))
	if err != nil {
		return nil, nil
	}
	hostKeys := map[string]bool{}
	for _, key := range known.Keys(serverAddress(target)) {
		hostKeys[ssh.FingerprintSHA256(key)] = true
	}
	var facts []core.Fact
	for _, p := range noted.Servers {
		key, err := identity.ParseSSHPublicKey(p.PublicKey)
		if err != nil || !hostKeys[p.HostKey] {
			continue
		}
		facts = append(facts, core.NewFact("mintyx.pairings", target.ID, identity.FactKindPairedKey, key.Fingerprint, map[string]any{
			"public_key": p.PublicKey, "fingerprint": key.Fingerprint,
		}))
	}
	return facts, nil
}
