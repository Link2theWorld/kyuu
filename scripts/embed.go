// Package scripts holds the shell scripts that run on inspected hosts.
package scripts

import _ "embed"

// ReadonlyCollect is the read-only host collector. It runs in three ways: installed on the host as
// the forced command of the kyuu-ro key, streamed to sh over SSH, and on the machine KYUU runs on.
//
//go:embed kyuu-readonly-collect.sh
var ReadonlyCollect string
