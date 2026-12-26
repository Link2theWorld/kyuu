// Package fieldreplay replays behaviour described in public reports about agentic attack tools against
// KYUU's log detectors and host rules, and counts how many behaviours are recognised.
//
// Scenarios live in testdata/*.yaml. They are synthetic: addresses come from the documentation ranges,
// hosts from example.test, and timing follows the figures the cited reports give. benign.yaml holds
// ordinary traffic that must stay below the wake level, variants.yaml attacks that mix with it, notices.yaml what
// the owner hears about although nobody is blocked, and TestOrdinaryDays makes up whole days of visitors. The
// package holds tests only;
// `go test -v -run TestFieldReportCoverage ./internal/fieldreplay` prints the coverage table.
package fieldreplay
