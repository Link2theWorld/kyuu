## Summary

- What deterministic behavior, collector, rule, notifier, or documentation does this PR change?

## Design Red-Line Checklist

- [ ] **Deterministic core & `--no-llm` parity:** Findings, severity, and ranking remain deterministic without an LLM.
- [ ] **Read-only by default & no hack-back:** Collectors only read state; no offensive or counter-attack logic.
- [ ] **No plaintext secrets stored or emitted:** Secret values are never persisted in SQLite, facts, findings, or logs.

## Actions and Dependencies

- [ ] New or updated actions, Go modules, and images are locked and were released at least 7 days ago, or this PR has none. See [Merging a Pull Request](https://github.com/Link2theWorld/kyuu/blob/main/CONTRIBUTING.md#merging-a-pull-request).

## Verification

- [ ] `go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] `CGO_ENABLED=0 go build ./...`
