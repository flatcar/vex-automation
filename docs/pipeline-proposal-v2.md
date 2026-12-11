# Proposal (v2): Security Findings, Decisions and VEX per Flatcar Release

Extends the
[v1 proposal](https://github.com/flatcar/security-triage/blob/main/proposal/pipeline-proposal.md).
Replaces its single decisions file and revalidation section, and the
rolling-forward mechanic in [`plan.md` §5](plan.md#5-rolling-forward-mechanic).

## Problem

- `vex-automation` does everything in one Go binary: SBOM loading, advisory
  matching, Gentoo version logic, release diffs, changelogs and VEX.
- **The same things are reimplemented several times**, often things
  upstream already provides, such as Gentoo version matching, which Portage
  does natively:
  - SBOM loading: `vex-automation` and `security-triage` (`sbom.py`).
  - Gentoo version comparison: `vex-automation` (Go port of PMS),
    `security-triage` (integers only, not PMS-correct) and pkg-auto (copied
    eclass code).
  - Advisory readers: Gentoo Bugzilla in both `vex-automation` and
    `security-triage`; Go vulndb and RustSec in `security-triage`, which
    OSV already aggregates.
- **Bash scripts reproduce the same logic again**, e.g. pkg-auto's version
  comparison and metadata parsing. Small, easy-to-call tools let scripts
  replace that code with one tool call, so the logic is written and tested
  once.
- Triage decisions are not stored, and nothing ties them to a release.
- Only the Alpha `current` SBOM is checked; published VEX is never corrected.

## What we write

| Repo | Lang | State | What it does |
|---|---|---|---|
| security-schemas | JSON | New | Defines formats, test fixtures |
| osv-findings | Go | New | Checks Go/Cargo modules on OSV |
| gentoo-security-tools | Python | New | Checks ebuilds vs GLSA, Bugzilla |
| security-triage | Python | Changed | LLM triage, opens decision PRs |
| security-decisions | Data | New | Stores approved decisions |
| vex-automation | Go | Slimmed | Daily VEX, triage queue |
| flatcar-package-delta | Python | New | Package and CVE changelogs |

`osv-findings` and `gentoo-security-tools` (packages `glsa` and `bugzilla`)
are extracted from `vex-automation`. Tools exchange only JSON files whose
formats and fixtures live in `security-schemas`.

## Pipeline

Green boxes are the repos above. The loop runs daily: VEX is generated from
what is known today, new findings go to triage, and approved decisions
update the VEX on the next run.

```mermaid
flowchart LR
    SB["SPDX SBOMs or inventory.json<br/>all supported releases"]:::input
    OSV["osv-findings"]:::repo
    GST["gentoo-security-tools<br/>(glsa, bugzilla)"]:::repo
    F["findings"]:::data
    G["vex-automation<br/>(daily)"]:::repo
    B[("Akamai bucket")]:::out
    A["security-triage<br/>(agent)"]:::repo
    R["maintainer review"]:::gate
    D[("security-decisions")]:::repo
    W["flatcar-package-delta"]:::repo
    N["changelogs"]:::out

    SB --> OSV & GST --> F --> G
    SB --> G
    G -->|VEX, on change| B
    G -->|findings without a decision| A --> R -->|PR| D
    D -->|next run| G
    SB & F & D --> W --> N

    classDef input fill:#dff0ff,stroke:#3366cc,color:#000
    classDef repo fill:#dcfce7,stroke:#15803d,color:#000
    classDef data fill:#f3f4f6,stroke:#4b5563,color:#000
    classDef gate fill:#fff3cd,stroke:#cc9900,color:#000
    classDef out fill:#d9f2d9,stroke:#339933,color:#000
```

## Dependencies

The split is designed to write as little of our own code as possible:

- **Reuse outside libraries** instead of reimplementing them: SPDX parsing
  (spdx/tools-python, tools-golang), Gentoo version and atom logic
  (Portage/pkgcore), OSV matching (OSV's client and API), OpenVEX
  (go-vex).
- **Reuse our own code once:** each job lives in one repo, and others use
  its output or import it instead of keeping a copy.
- **Use the language with the best native tooling for each job:** Python
  for Gentoo work, because Portage and pkgcore are Python; Go for OSV and
  VEX, because their main libraries are Go.

Arrows point from a library to the repo using it.

```mermaid
flowchart TB
    subgraph PY["Python"]
        direction TB
        PORT["Portage / pkgcore"]:::lib
        SPY["spdx/tools-python<br/>packageurl-python"]:::lib
        GST["gentoo-security-tools"]:::repo
        PD["flatcar-package-delta"]:::repo
        TRI["security-triage"]:::repo
        PORT --> GST & PD
        SPY --> GST & PD & TRI
        GST --> TRI
    end
    subgraph GO["Go"]
        direction TB
        OSVC["OSV Go client"]:::lib
        SGO["spdx/tools-golang<br/>packageurl-go"]:::lib
        GOVEX["openvex/go-vex"]:::lib
        GOGIT["go-git"]:::lib
        OSVF["osv-findings"]:::repo
        VEX["vex-automation"]:::repo
        OSVC --> OSVF
        SGO --> OSVF & VEX
        GOVEX & GOGIT --> VEX
    end

    classDef lib fill:#dff0ff,stroke:#3366cc,color:#000
    classDef repo fill:#dcfce7,stroke:#15803d,color:#000
```

- Services: `osv-findings` calls the OSV.dev API; `gentoo-security-tools`
  reads the GLSA git repo and Gentoo Bugzilla; `security-triage` calls the
  GitHub API and an LLM on STACKIT's AI service, later behind a LiteLLM
  proxy.
- Gentoo's [bot policy](https://bugs.gentoo.org/bots.html) does not allow
  automated Bugzilla searches without an exception, which we do not have.
  Bugzilla data comes from offline snapshots or a permitted mirror until
  Gentoo agrees.
- `security-triage` and `vex-automation` (through go-git) read
  `flatcar/scripts` at release tags for evidence.

## How it works

1. **Inputs:** every tool reads SPDX through the official library or
   `inventory.json`, a purl list with release, arch and component. Shared
   fixtures pin the mapping, e.g. Go stdlib has `pkg:golang/stdlib@1.25.3`
   but `versionInfo` `go1.25.3`.
2. **Findings:** OSV-schema advisory plus a match envelope: release, arch,
   component, purl, version, advisory ID, source snapshot, and the source's
   verdict (`affected`, `fixed`, `not_affected`, `under_investigation`)
   with its reason. Sources own all version comparison; consumers only read
   verdicts. Sources also report resolved advisories: `osv-findings`
   re-checks advisory IDs from the previous run, because OSV only returns
   advisories that affect the queried version.
3. **Triage per (CVE, package, version, arch, component),** not per
   release. The agent reads `flatcar/scripts` at the release tag and
   records evidence as `path@blob-sha`. It only proposes; a maintainer
   approves.
4. **Daily VEX run:** `vex-automation` regenerates every supported
   release's VEX from packages, findings and decisions; nobody edits VEX
   by hand. `fixed` and `not_affected` verdicts from sources are kept.
   `affected` or uncertain findings without a decision become
   `under_investigation` and go to `security-triage`; once a decision is
   merged, the next run updates the VEX.
5. **Reusing decisions:** a decision keeps applying to a newer release with
   the same package version, arch and component while every evidence blob
   and the advisory fingerprint (hash of `affected`, `severity`, `summary`,
   `details`) are unchanged. Arch and component are required because the
   same build files branch on the board. If anything changes, the finding
   goes back to triage with the old decision as prior.
6. **Changelogs:** `package-delta packages | security | notes` on explicit
   A and B. It refuses findings from different advisory snapshots, which
   would show every new advisory as introduced.

## Decisions

```
decisions/<category>/<package>/<CVE>/<version>/<arch>-<component>-<evidence-hash>.json
```

```json
{"cve": "CVE-2026-1234", "package": "app-misc/abc", "version": "2.3.1-r2",
 "arch": "amd64", "component": "image",
 "status": "not_affected", "justification": "vulnerable_code_not_present",
 "rationale": "…", "reviewer": "…", "decided_at": "2026-12-10",
 "evidence_release": "4459.1.0", "evidence": ["<path>@<blob-sha>"],
 "advisory": {"id": "GLSA-202612-01", "fingerprint": "sha256:…"}}
```

- Own repo, not `scripts`: one branch for all channels, no build CI, and the
  bot never writes to build sources.
- One file per decision: no merge conflicts, clean PR diffs. No database.
- `review apply` opens one PR per review batch. The bot can only open PRs;
  security reviewers merge.

## VEX publishing

- Akamai (Linode) Object Storage bucket, per release like the SBOMs, with
  bucket versioning as the publish history.
- Mutable by design, so new CVEs reach published releases. Each change bumps
  the document `version`; unchanged output is not uploaded.
- Jobs run on GitHub Actions now, likely Akamai's Jenkins later, so they stay
  plain CLI calls.

## Open questions

- Prompt injection: advisory text is attacker-controlled agent input.
- Which releases count as supported? Nothing models this today.
- Resolved USE flags are deferred; the agent reads configuration meanwhile.
