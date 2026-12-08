# Bugzilla integration: rework notes

> **Implementation status: rework published in PR #24; final reviews pending.**
> This replaces the original full-corpus/comment design in PR #24.
> The [source README](../internal/source/bugzilla/README.md) is the current contract.
> Publication and final review status are tracked in the PR.
> Public Gentoo REST acquisition is blocked pending upstream agreement.

## Why rework it

Before rework, the published branch added 2,582 lines across 30 files, with 29
commits and a 314-line title parser. It downloaded every public security report and all
comments before filtering locally. Comments and advisory links never affected
matching. Repeated review fixes grew a prose parser and validation machinery
without demonstrating useful real-report coverage.

Gentoo Bugzilla is already overloaded. Minimizing upstream work is a primary
requirement, not a later optimization. Readability and reuse matter equally:
the code should be understandable to an experienced engineer unfamiliar with Go.
Moving the same complexity into more helpers or files does not meet that goal.

## Local changes

| Concern | Rework |
|---|---|
| Upstream permission | Block public Gentoo REST searches before HTTP: its bot policy requires an exception, and none is documented. Fetch only from an explicitly configured permitted source; no approved mirror is supplied |
| Unscoped acquisition | Require SBOMs; search the union of qualified ebuild names in batches of 25, never the entire corpus |
| Repeated downloads | Reuse a covering cache for 24 hours without requests; fresh-cache expansion searches only new packages and retains the old expiry |
| Upstream pressure | Sequential requests, five-second pauses, 100-request and 16 MiB cumulative limits; stop on errors without retries |
| Unused data | Remove comments, unused metadata and their custom JSON validation |
| Parser sprawl | Remove `summary.go` and its English-grammar heuristics; keep an explicit, narrower prefix contract |
| Dense, hard-to-read code | Make acquisition stages and parser decisions explicit in the existing files; use descriptive names and explain API/evidence rules beside the code |
| Repeated work | Prepare report identities once for diagnostics, duplicates and both diff sides |
| Duplicate indexing | Share the existing SBOM-domain ebuild index with GLSA, retaining installed versions |
| Duplicate scope checks | Share snapshot inventory lookup between cache extension and offline input validation |
| False fixes | Preserve shared evidence resolution, evaluated GLSA verdicts, exact package identities and uncertain-only candidates |
| Misleading completeness | Schema 2 records explicit search scope and fetch time, not a full Bugzilla mirror |
| Review overhead | Reconcile source documentation and replace the old patch-history proposal |

Fresh-cache reuse and overload handling are regression-tested with request
counts. Tests do not contact Gentoo. Default pacing is also tested by cancelling
the wait before a second request, and the request budget is exercised locally.

## Intentional compatibility changes

Sync now requires inventory. Old schema 1 snapshots must be replaced with
schema 2 using the required SBOMs and `--max-age=0`. Both compared inventories
must be covered by the same snapshot. No automatic network fallback is permitted
in `generate` or `diff`.

Development schema 2 snapshots fetched before the explicit OR-search correction
must also be rebuilt with `--max-age=0`; their recorded names cannot prove that
the old AND searches returned the intended package hits.

Complex titles previously accepted by English heuristics can now be unresolved,
including repeated package names, links and `affects` prose. For example,
`dev-libs/openssl: affects OpenSSL in stable branches and LibreSSL` must not become
an OpenSSL-only candidate. Even a legitimate single-package description such as
`dev-libs/openssl: OpenSSL and TLS certificate validation issue` stays unresolved
under the narrower contract. Do not claim unchanged parser recall.

Inventory validation, title prefixes and additional-reference detection share
the Portage category/package grammar, including unhyphenated, uppercase and
underscore-prefixed categories. Ordinary `read/write` is indistinguishable from
another qualified package token and now stays unresolved. This deliberately
replaces its earlier acceptance without introducing English-word exceptions.

Follow-up review regressions also cover slash-separated repeated package names,
explicit `CVE-... in ...` scope clauses, standard evidence URLs for mirrors and
missing duplicate metadata. One shared report decoder requires `dupe_of` at both
input boundaries while accepting an explicit `null`. These fixes add no requests.
Transport regressions additionally reproduce automatic GET replay and redirects
bypassing the request budget. Sync now uses fresh HTTP/1 connections and rejects
redirects. This trades an extra TLS handshake per request for strict no-retry
behavior; cache reuse remains the primary way to avoid upstream work.
Search now explicitly selects Bugzilla's OR operator instead of its AND default.
Alias-free duplicates inherit CVEs only after checking their complete
same-package chain of at most 32 reports. Longer chains and conflicting nonempty
CVE sets retain the original Gentoo identity; direct aliases survive inconsistent
duplicate metadata. The fixed walk bound replaces per-report visited maps and
prevents quadratic preparation on long accepted chains.

The [published Gentoo bot policy](https://bugs.gentoo.org/bots.html) allows
direct bug pages, not REST searches absent a listed exception. No exception is
documented for this project, so public-source fetches are now blocked before HTTP.
A permitted source must be configured explicitly; this PR provides no approved
mirror. Existing snapshots remain valid offline inputs. Pacing and caching alone
do not grant permission to query upstream.

## Remaining tradeoffs and acceptance

Scoped cache refresh is TTL-based, not modification-delta synchronization.
Independent processes/cache files can still duplicate work, so jobs
should share the snapshot and avoid concurrent syncs. API-side substring search
can return unrelated hits; it reduces transferred data but does not measure
server-side query cost. No live performance claim is made.

Historical reports can remain uncertain indefinitely without evaluated evidence.
Do not hide that noise by guessing from age, title versions or closure.
The historical-corpus replay below measures the effect of this contract, not
its recall against all security issues. Only broaden grammar or acquisition
when evidence justifies the extra code and upstream cost.

## Verification

The full race/coverage suite passed, including four real-release comparisons.
The terminal-only progress test initially skipped without a TTY, then passed
separately in a pseudo-terminal. After the cache-extension change, the offline
race suite, formatter, lint and vet passed again. All six release-target builds
passed: Linux, macOS and Windows, each on amd64 and arm64.

The saved old/new binaries were compared across 28 offline cases: 23 unchanged,
five intentional changes, no unexpected differences. Intentional changes cover
root/help descriptions, sync flags, schema migration and required sync inventory.
Bugzilla-enabled replay uses equivalent schema 1/2 fixtures and compares
findings/status/evidence separately from intentionally changed provenance.
Other output normalization removes only timestamps and their canonical document ID.
The reusable harness is in ignored `local-scripts/compare-bugzilla-cleanup.py`,
with artifacts under `.local/bugzilla-rework/`.

The readability-only pass uses published `e6e5945` as a separate behavior baseline.
Before removing its temporary differential test, the old and reorganized parsers
agreed on package names and diagnostic reasons for two million generated titles.
All 28 CLI comparisons against that baseline were unchanged, including source
provenance. A subsequent regression reproduces conflicting CVE sets in duplicate
chains; that correction intentionally retains a Gentoo fallback instead of
inheriting ambiguous CVEs.
A second reuse pass prepares direct CVE sets once for all duplicate-chain walks
and uses standard-library slice concatenation for supporting evidence. Two
million generated report identities agreed with the preceding implementation;
the temporary differential test was then removed.
Cache lookup and fetching now share the normalized source URL, including an
explicitly empty override. A cancelled-context regression confirms that this
default-source case reuses a fresh cache rather than attempting a refresh.

An existing 2026-12-02 snapshot of 16,668 reports was reused for an entirely
offline corpus replay. Emulating the documented substring search for the 336
ebuild names across seven cached release SBOMs selected 1,763 reports. Their
minimal metadata occupied 456,275 bytes versus the old 69,872,215-byte snapshot
with comments. This measures a local projection, not real HTTP traffic or query
cost. In that initial replay, 430 title hits stayed unresolved.

All four release pairs retained identical fixed-entry sets, including 71 fixes
for the alpha pair. That pair lost 33 uncertainty keys and gained two compared
with the old parser (net review count: 1,062 to 1,031). Ordinary descriptions
repeating the package name account for many losses; these are deliberate coverage
tradeoffs, not all corrected false positives. Source-only reports still produce
substantial persistent uncertainty. No new Bugzilla API calls were made.

The 2026-12-08 follow-up replay, including the shared category grammar and earlier
scope corrections, has 462 unresolved reports and 1,017 review entries per release
pair. All four fixed-entry sets remain unchanged. These are updated local coverage
tradeoffs, not measured recall or upstream traffic improvements.

| Code lines, excluding blanks/comments | Before rework | Initial cleanup (`c0ec760`) |
|---|---:|---:|
| All Go production | 3,442 | 3,214 |
| All Go tests | 5,435 | 5,152 |
| Bugzilla source production | 749 | 461 |
| Bugzilla source tests | 725 | 357 |

Counts compare the initial cleanup at `c0ec760` with the original PR head,
before follow-up review fixes and unrelated upstream `main` changes. The root
command retains both upstream `diff-packages` and optional Bugzilla sync support.

Fewer lines alone do not prove readability or correctness. Parser acceptance is
intentionally different; no measured security-issue recall or upstream CPU
improvement is claimed. Publication requires three consecutive clean independent
local reviews; final acceptance also requires three clean Copilot reviews on one
unchanged head and green CI. Do not merge as part of this cleanup.

## Decision Log

| Date | Decision |
|---|---|
| 2026-12-07 | No full-corpus mirroring, comment enrichment, parallel fetches or automatic retries against overloaded Bugzilla. |
| 2026-12-07 | Reuse domain owners and existing libraries only where semantics fit; no generic parser, cache, worker-pool or validation framework. |
| 2026-12-07 | Narrow behavior explicitly rather than preserving an unreadable prose parser. Preserve source precedence and exact-version evidence. |
| 2026-12-08 | Share Portage category/package grammar across inventory and title checks. Preserve identity case and leave ambiguous slash prose unresolved rather than guessing English exceptions. |
| 2026-12-08 | Block public Gentoo REST acquisition pending a documented exception; require an explicitly configured permitted source. Preserve offline cache use. Bound duplicate inheritance to 32 reports rather than add graph-processing machinery; longer chains retain uncertainty. |
