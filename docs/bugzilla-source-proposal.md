# Gentoo Bugzilla source for flatcar-vex

> **Implementation status: reworked locally on PR #24's branch; final reviews pending.**
> This proposal records the architecture and limits. The
> [source README](../internal/source/bugzilla/README.md) defines the implemented
> contract; [rework notes](bugzilla-rework.md) track remaining validation.
> Public Gentoo REST acquisition is blocked pending upstream agreement.

## Purpose and evidence

Gentoo security reports may precede a GLSA or never receive one. Associate them
with ebuilds shipped by Flatcar so maintainers can review otherwise invisible
CVEs. A package reference is not proof of affected or fixed versions.

Earlier investigation recorded reports
[983498](https://bugs.gentoo.org/983498) (OpenSSL, multiple branch versions and
CVE aliases), [971972](https://bugs.gentoo.org/971972) (OpenSC with a version in
the title), [987659](https://bugs.gentoo.org/987659) (different version detail in
title and comments), and [986919](https://bugs.gentoo.org/986919) (resolved GPGME).
These motivate retaining uncertainty and resolved reports, not inferring Flatcar
applicability from titles or Gentoo closure. They are historical observations,
not fresh API checks or measured recall improvements.

## Architecture

```mermaid
flowchart LR
    I[/"Release SBOM(s)"/] --> S["Scoped metadata sync"]
    B["Permitted Bugzilla REST source"] --> S
    C[("Shared local cache")] --> S
    S --> C
    C --> M["Prepare package identities once"]
    I --> M
    M --> R["Resolve candidates per CVE and exact package"]
    G["Existing GLSA / OSV findings"] --> R
    R --> V["generate / diff"]

    classDef source fill:#dbeafe,stroke:#2563eb,color:#000
    classDef existing fill:#dcfce7,stroke:#15803d,color:#000
    class B,S,C,M source
    class I,G,R,V existing
```

Fetching is a separate, explicit operation. Generation and release comparison
read one snapshot offline, and both diff inventories must be covered by it.
Bugzilla is opt-in and independent of OSV; disabling OSV cannot bypass snapshot
validation.

Gentoo's [bot policy](https://bugs.gentoo.org/bots.html) does not permit automated
REST searches without a listed exception. No exception is documented here, so
the client blocks public Gentoo fetches before HTTP. A separately permitted source
must be configured explicitly; this PR supplies no approved mirror. Offline
matching and fresh-cache reuse remain available. Do not treat pacing as approval.

An overloaded API must not be used as a bulk mirror. Search only for
inventoried ebuild names, grouped into documented substring-OR searches.
Fetch minimal metadata, no comments or linked advisories. Reuse a matching cache;
pace and bound the remaining sequential requests. Stop on failure rather than
retrying an overloaded upstream. Failed refreshes preserve the old input.
Current numeric defaults and migration instructions live in the source README.

The cache refreshes scoped metadata after its TTL. While fresh, it searches only
new packages when the inventory grows, preserving the original cache age.
It does not yet merge modification deltas or coordinate concurrent processes.
Operators should share one snapshot across jobs. A snapshot records successful
searches, not all Gentoo security knowledge or an atomic database export.

## Matching and source precedence

Use the existing SBOM package identity and Portage version parser. Accept a
bounded single-package title prefix; leave complex prose unresolved rather than
building a natural-language grammar. Title versions, report age and resolution
never establish applicability.

Every directly associated CVE gets its own package-only candidate. An alias-free
duplicate may inherit aliases only through a same-package chain already in the
snapshot and containing at most 32 reports; otherwise retain `GENTOO-BUG-<id>`.
This bounds repeated chain traversal without introducing a graph framework.
Do not issue enrichment requests
for duplicate targets.

| Evidence for the same CVE and exact installed package | Result |
|---|---|
| Bugzilla only | `under_investigation`, with report reference |
| Evaluated GLSA plus Bugzilla candidate | Preserve the evaluated status and attach Bugzilla evidence |
| Different package or installed version | Keep independent findings before output aggregation |

`vuln.Resolve` and `ReferencesOf` own shared evidence handling. Both outputs reuse
them; no source-specific resolver or new output schema is needed. Uncertain
candidates cannot create security-fix changelog lines. Persistent historical
candidates remain an explicit limitation, not a reason to guess fixes.

## Decision Log

| Date | Decision |
|---|---|
| 2026-12-08 | Block public Gentoo REST searches until an upstream exception is documented. Require a separately permitted source for acquisition; existing snapshots remain offline inputs. Bound duplicate inheritance to 32 reports, preserving fallback beyond it and direct aliases regardless of chain metadata. |
| 2026-12-07 | Replace full-corpus/comment acquisition with SBOM-scoped, cached metadata searches. API load takes precedence over enrichment and automatic recovery. |
| 2026-12-07 | Narrow title grammar intentionally; do not retain arbitrary prose heuristics merely for compatibility with the unpublished PR. |
| 2026-12-07 | Reuse existing SBOM indexing, Portage parsing, findings and output resolution. Keep source-specific work in the existing Bugzilla package. |
| 2026-12-07 | Defer incremental synchronization, version inference, approved-decision import and any LLM extraction. Validate usefulness against an existing corpus before broadening scope or fetching more data. |

REST search semantics were checked against the
[Bugzilla bug API documentation](https://bugzilla.readthedocs.io/en/latest/api/core/v1/bug.html).
Implementation tests use local HTTP fixtures, not Gentoo.
