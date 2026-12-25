package core

// AskReason says why KYUU leaves everything about a source to a person, even where it may act by itself. It is empty where it
// does not.
type AskReason string

const (
	AskOutsideDecoy AskReason = "outside_decoy" // anybody can find a decoy on the outside
	AskUnsureSource AskReason = "unsure_source" // the log does not show for sure whose requests they were
	AskMaybeOwner   AskReason = "maybe_owner"   // the people who run the server do the same
	AskManyPeople   AskReason = "many_people"   // several people signed in from the address, and mistyped passwords come from it too
	AskKnownAccount AskReason = "known_account" // the server has the account, and few can know of it
)

func (r AskReason) String() string {
	switch r {
	case AskOutsideDecoy:
		return "the source only touched decoys on the outside"
	case AskUnsureSource:
		return "a client can write this address into the log"
	case AskMaybeOwner:
		return "it may be somebody who runs the server"
	case AskManyPeople:
		return "several people signed in from this address"
	case AskKnownAccount:
		return "it may be somebody with an account on the server"
	}
	return ""
}
