package egress

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// File names that the collectors read from a fixture or local directory.
var (
	iptablesFiles      = []string{"iptables.txt", "iptables-save.txt", "egress_iptables.txt"}
	nftablesFiles      = []string{"nftables.txt", "nft.txt", "egress_nftables.txt"}
	ufwFiles           = []string{"ufw.txt", "ufw_status.txt", "egress_ufw.txt"}
	dockerNetworkFiles = []string{"docker_networks.json", "egress_docker_networks.json"}
	ssFiles            = []string{"ss.txt", "egress_ss.txt"}
	conntrackFiles     = []string{"conntrack.txt", "egress_conntrack.txt"}
	outboundLogFiles   = []string{"dns.log", "proxy.log", "egress.log", "egress_dns.log"}
)

// readFirstFile returns the first of names in dir that has content, or nil. A file that exists and
// cannot be read is an error.
func readFirstFile(dir string, names []string) ([]byte, error) {
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			return raw, nil
		}
	}
	return nil, nil
}

// SnapshotMissing says why the collectors have no outbound data of target, or returns nil when its
// directory holds a snapshot file.
func SnapshotMissing(target core.TargetConfig) error {
	dir := strings.TrimSpace(target.FixturePath)
	if dir == "" {
		dir = strings.TrimSpace(target.LocalRoot)
	}
	if dir == "" {
		return errors.New("outbound traffic not read: not collected over SSH")
	}
	for _, names := range [][]string{iptablesFiles, nftablesFiles, ufwFiles, dockerNetworkFiles, ssFiles, conntrackFiles, outboundLogFiles} {
		if raw, err := readFirstFile(dir, names); err != nil || raw != nil {
			return err
		}
	}
	return fmt.Errorf("outbound traffic not read: no snapshot file such as ufw_status.txt, ss.txt or dns.log in %s", dir)
}
