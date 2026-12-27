# Checks of source code

`internal/codecheck` looks through a folder with source code on the user's own computer, the way a CI job does. It needs Docker. Three tools run one after the other, each in its own container:

| Tool | Looks for | Version | Download | Licence |
| --- | --- | --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Keys that were left in the code | 8.30.1 of 2026-03-21 | 25 MB | MIT |
| [Semgrep CE](https://github.com/semgrep/semgrep) | Risky code | 1.190.0 of 2026-12-17 | 460 MB | LGPL-2.1 |
| [Trivy](https://github.com/aquasecurity/trivy) | Known problems in the versions of dependencies | 0.69.3 of 2026-03-03 | 55 MB, and 157 MB for its list | Apache-2.0 |

On the disk the images take 2 GB and Trivy's list another 2 GB. KYUU ships none of the tools.

## No code leaves the computer

`Prepare` downloads the images and Trivy's list of known problems. It knows no folder, and its container sees only the cache directory of KYUU.

`Run` starts the containers that read the folder. They have no network, cannot write to the folder or to their own image, and hold no privileges. They run as the user who runs KYUU, with 2 GB of memory, two processors and ten minutes each. A Docker that runs on another computer is refused.

A result says where a key is and of which kind. The key itself is hidden by Gitleaks, and KYUU does not read the fields that would hold it. Names and texts from a tool lose control characters and are cut to a length.

## Semgrep's rules

The 34 rules in `internal/codecheck/rules.yml` were written for KYUU: PHP, JavaScript and TypeScript, Python, Go, Java, Ruby. The public set at [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) is larger, but its [licence](https://semgrep.dev/legal/rules-license) allows internal use only and no distribution. Own rules are 17 KB, come under the licence of KYUU and need no download. They find the common mistakes and not more.

## Trivy's version

In March 2026 somebody published Trivy 0.69.4, 0.69.5 and 0.69.6 with a program that steals keys. The [advisory of the project](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) names 0.69.2 and 0.69.3 as safe. Three later advisories cover 0.69.3 too. They are about plugins, Helm charts and lists from other sources, which KYUU does not use.

## What stays unchecked

- Keys that are only in the history of a repository.
- Dependencies without a lock file. Where Trivy finds no list of dependencies at all, the report names it under `Failed`.
- Files that `.gitignore` or `.semgrepignore` names, for Semgrep. It also skips tests.
- What the project itself has marked as harmless, in `.gitleaks.toml`, `.gitleaksignore` or a comment such as `nosemgrep`.

## Changing a version

Take one that is at least seven days old, and its digest for all platforms:

```sh
docker buildx imagetools inspect ghcr.io/gitleaks/gitleaks:v8.30.1
```

Then try it. The test downloads everything into `KYUU_LIVE_CACHE`, or into a directory that it deletes:

```sh
KYUU_LIVE=1 go test -run TestLive -v ./internal/codecheck
```
