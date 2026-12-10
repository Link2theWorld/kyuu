## Summary

- What deterministic behavior, collector, rule, notifier, or documentation does this PR change?

## Design Red-Line Checklist

- [ ] **Deterministic core & `--no-llm` parity:** Findings, severity, and ranking remain deterministic without an LLM.
- [ ] **Read-only by default & no hack-back:** Collectors only read state; no offensive or counter-attack logic.
- [ ] **No plaintext secrets stored or emitted:** Secret values are never persisted in SQLite, facts, findings, or logs.
- [ ] **DCO sign-off:** Commits include `Signed-off-by` (`git commit -s`) under AGPL-3.0.

## Verification

- [ ] `go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] `CGO_ENABLED=0 go build ./...`
