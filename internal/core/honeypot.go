package core

import "time"

// HoneypotReading sums up what attackers did on the honeypots of one server in the 24 hours before KYUU read their logs.
// Except for the numbers and addresses, attackers chose what is in it.
type HoneypotReading struct {
	Server string    `json:"server"`
	ReadAt time.Time `json:"read_at"`
	From   time.Time `json:"from"` // when the first of Hours begins
	// Refused says that KYUU did not read the list of the logs, because others than root could change it.
	Refused   bool             `json:"refused,omitempty"`
	Records   int              `json:"records"`
	Sources   int              `json:"sources"` // different addresses, with those that Attackers leaves out
	Cut       bool             `json:"cut,omitempty"`
	Links     []string         `json:"links,omitempty"`  // logs behind a link, which were not read
	Hours     []int            `json:"hours"`            // records in each of 24 hours
	Attackers []HoneypotSource `json:"attackers"`        // those who did the most different things first
	Others    []string         `json:"others,omitempty"` // addresses that Attackers leaves out
	// Keys counts the fake keys that the honeypots gave away. It is nil when the owner named no list of them.
	Keys *HoneypotKeys `json:"keys,omitempty"`
	// Uses says who used a fake key somewhere else. It is nil when the owner named no log of that.
	Uses *HoneypotUses `json:"uses,omitempty"`
}

// HoneypotKeys counts fake keys. A honeypot makes a new one for each visitor.
type HoneypotKeys struct {
	Given int       `json:"given"` // all on the list
	Day   int       `json:"day"`   // given in the 24 hours before the reading
	Last  time.Time `json:"last"`  // when the newest was given. Zero when there is none.
	Cut   bool      `json:"cut,omitempty"`
}

// HoneypotUses is who came back with a fake key in the 24 hours before the reading. The database, mail server or network
// that such a key names is a listener of the owner.
type HoneypotUses struct {
	Records int           `json:"records"`
	Sources int           `json:"sources"` // different addresses, with those that By leaves out
	Cut     bool          `json:"cut,omitempty"`
	By      []HoneypotUse `json:"by"` // the busiest first
}

// HoneypotUse is one address that used fake keys.
type HoneypotUse struct {
	Address string    `json:"address"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Ports   []int     `json:"ports,omitempty"`
	Names   []string  `json:"names,omitempty"` // what the listener calls the service, such as smtp
}

// HoneypotHours is how many hours a HoneypotReading covers.
const HoneypotHours = 24

// HoneypotSource is what came from one address.
type HoneypotSource struct {
	Address string    `json:"address"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Ports   []int     `json:"ports,omitempty"`
	Names   []string  `json:"names,omitempty"`   // tags or events
	Samples []string  `json:"samples,omitempty"` // methods with paths, or events
	Hours   []int     `json:"hours"`
}
