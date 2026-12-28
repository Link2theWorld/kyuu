package identity

import (
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Mintyx pairs an app on this computer with a server: it puts a new key into the account MintyxUser, which can only
// forward to its panel, and notes the key on this computer. A fact of FactKindPairedKey is such a key of one target.
const (
	FactKindPairedKey = "trust.paired_key"
	MintyxUser        = "mintyx-link"
)

type pairedKeys map[string]bool

func pairedKeysOf(eval core.EvalContext) pairedKeys {
	out := pairedKeys{}
	for _, f := range eval.FactsOfKind(FactKindPairedKey) {
		if key := NormalizePublicKey(strVal(f.Data, "public_key")); key != "" {
			out[f.TargetID+"|"+key] = true
		}
	}
	return out
}

// has reports whether a pairing put the key there. The key is only known in the account of the pairing, and only while
// that account gets no shell and no rights.
func (p pairedKeys) has(k authKeyRecord, u userRecord) bool {
	if k.username != MintyxUser || !u.hasUID || strings.TrimSpace(u.shell) == "" || u.interactiveShell || isPrivilegedAccount(u) {
		return false
	}
	key := NormalizePublicKey(k.publicKey)
	return key != "" && p[k.targetID+"|"+key]
}
