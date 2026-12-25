package core

// AskReason says why KYUU leaves everything about a source to a person, even where it may act by itself. It is empty where it
// does not.
type AskReason string

const (
	AskOutsideDecoy AskReason = "outside_decoy" // anybody can find a decoy on the outside
	AskUnsureSource AskReason = "unsure_source" // the log does not show for sure whose requests they were
	AskMaybeOwner   AskReason = "maybe_owner"   // the people who run the server do the same
)

func (r AskReason) String() string {
	switch r {
	case AskOutsideDecoy:
		return "the source only touched decoys on the outside"
	case AskUnsureSource:
		return "a client can write this address into the log"
	case AskMaybeOwner:
		return "it may be somebody who runs the server"
	}
	return ""
}
