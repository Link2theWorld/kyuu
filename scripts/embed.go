// Package scripts holds the shell scripts that run on inspected hosts.
package scripts

import _ "embed"

// ReadonlyCollect is the read-only host collector. It runs in three ways: installed on the host as
// the forced command of the kyuu-ro key, streamed to sh over SSH, and on the machine KYUU runs on.
//
//go:embed kyuu-readonly-collect.sh
var ReadonlyCollect string

// Look answers one question about a host, such as what a process is. The collector hands it over when the forced
// command gets "kyuu-look"; hosts without the forced command get it streamed.
//
//go:embed kyuu-look.sh
var Look string

// TargetRemove takes off a server what kyuu-target-init.sh put on it.
//
//go:embed kyuu-target-remove.sh
var TargetRemove string
