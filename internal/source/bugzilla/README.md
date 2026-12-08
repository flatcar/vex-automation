# bugzilla

Associates public Gentoo security reports with shipped ebuilds. Reports are
package-only candidates, never affected/fixed version verdicts.

## Acquisition without mirroring

Gentoo's [bot policy](https://bugs.gentoo.org/bots.html) allows direct bug pages,
not automated REST searches without a listed exception. This project has no
documented exception, so fetching from public `bugs.gentoo.org` is blocked before
HTTP. Pacing and caching are not permission. Set `--base-url` to a source whose
operator permits these searches; no approved mirror is supplied by this PR.
Acquisition requires ASCII hostnames so HTTP's Unicode-to-IDNA normalization
cannot bypass the public-source block. This hostname restriction does not apply
to offline snapshots.
Existing public-source snapshots remain usable offline, including fresh-cache
reuse. Direct public sync remains blocked pending upstream agreement.

`sync-bugzilla` requires `--sbom`; repeat it for both releases of a diff.
It searches `Gentoo Security / Vulnerabilities` titles for the union of qualified
ebuild names, in batches of 25. Each `summary` batch explicitly selects
`short_desc_type=anywordssubstr` (OR); Bugzilla's default is AND.
Exact identity checks happen locally afterward.
Resolved reports are included because Gentoo closure says nothing about an
older Flatcar release.

Only IDs, aliases, titles, product/component, modification times and duplicate
links are fetched. No comments, advisory pages or per-report enrichment.
Requests are sequential, with five seconds between responses and the next
request, a maximum of 100 requests and a cumulative 16 MiB response budget.
Inventories exceeding 2,500 distinct names are rejected before any request:
even empty results cannot fit their minimum batch count into the request budget.
Pagination stops as soon as the remaining batches cannot fit that budget.
The CLI also defaults to a 15-minute timeout. Errors, including 429/503 and
transport failures, stop the sync without automatic retries. `Retry-After` is
included in HTTP errors; the client does not sleep and retry the overloaded API.
Fresh HTTP/1 connections prevent implicit transport retries; redirects are errors,
so configure the final base URL. This costs one TLS handshake per HTTPS request,
but prevents hidden requests outside the pacing and request budget.

An existing source-matching snapshot covering the requested inventory is reused
for 24 hours by default, with **zero requests**, unless `--max-age=0` is given.
While a cache is fresh, inventory expansion searches only previously unsearched
packages and merges their hits without resetting the older records' age.
Both cache expansion and overlapping search batches retain the newest observed
report modification, even if a later response contains older metadata.
Cache source comparison shares the validated URL parser with acquisition.
Scheme and DNS hostname casing and trailing slashes are normalized; mount-path
case is preserved.
Expired caches trigger a scoped metadata refresh, not modification-delta
synchronization. Share the snapshot across jobs instead of syncing per release
or package. Separate cache files/processes do not coordinate.

Search advances by ascending report ID and continues until an empty page, even
after a short page. API faults, malformed responses and unusable records fail
the operation. Only a validated snapshot replaces the old file; failed refreshes
leave it unchanged. The searches are not an atomic upstream database snapshot.
New public snapshots use mode `0644`; replacements preserve existing permission
bits. Atomic replacement does not preserve ownership or ACLs. For group-shared
caches, configure group inheritance on the parent directory.
Duplicate metadata must include `dupe_of`; an explicit `null` means no duplicate.
The same decoder enforces this for REST responses and local snapshots.

## Offline matching

Schema 2 records searched package names, source URL, fetch time and report
metadata. Schema 1 full-corpus/comment snapshots are rejected; replace them by
running sync with the required SBOMs and `--max-age=0`.

`generate` and `diff` use `--bugzilla-file` without contacting Bugzilla, and
reject snapshots that do not cover every compared inventory. Identities are
prepared once and reused on both sides. Output records source, scope size,
fetch time, file SHA-256 and unresolved count. `--verbose` logs unresolved IDs
and reasons; their metadata remains in the snapshot.

The bounded title format is one qualified package prefix followed by colon and
whitespace (or terminal colon). One shared Portage name pattern accepts valid
categories, including unhyphenated, uppercase and underscore-prefixed names.
Compact Gentoo versions, version lists and slot suffixes are accepted using the
existing Portage parser. Multiple prefix
packages, additional qualified references, links, `affects` assertions and
repeated package-name prose (including slash-separated names) remain unresolved.
Any further `category/package` token requires review, including ordinary wording
such as `read/write`. No English-word exceptions are guessed.
Explicit `CVE-... in ...` and `CVE-... for ...` clauses, including `is`, `only` and
parenthesized scopes, require review rather than assigning every alias to the
prefix package.
Plain CVE lists are accepted. Even ordinary descriptions can fall outside this
deliberately narrow contract; this is not English parsing.

Each CVE alias becomes a separate candidate for every matching installed version,
preserving the original PURL. Without a CVE, the ID is `GENTOO-BUG-<id>`.
Evidence uses the source installation's standard `show_bug.cgi` URL, retaining
Gentoo's existing short links for the default source.
Alias-free duplicates may inherit CVEs only along a same-package chain of at
most 32 reports, including the starting report, present in the snapshot.
The whole chain is checked before inheritance; missing, ambiguous or cyclic
targets, conflicting CVE sets and chains exceeding that limit retain the fallback.
This bounds preparation work without allocating a visited map for every report.
Direct CVE aliases remain evidence even when a report's duplicate metadata is
inconsistent.

The shared `vuln.Resolve` attaches supporting references to evaluated findings
for the same CVE and exact installed package without weakening GLSA verdicts.
Other candidates remain `under_investigation` and cannot become security-fix
changelog entries. Missing reports never establish a fix. Historical candidates
can persist until evaluated evidence resolves them.

Read acquisition top-down: `Fetch` validates the inventory and assembles the
snapshot; `search` owns batching, pacing and the shared budget; `searchPage` owns
one HTTP exchange. Storage and cache merging are in `snapshot.go`.

In `match.go`, `packageFromSummary` separates title structure, the Gentoo atom
and ambiguous description scope. `Prepare` normalizes each report's direct CVEs
once and reuses them while resolving duplicate identities;
`Match` only binds those prepared identities to installed packages. Version
inference, incremental sync and maintainer-decision import remain outside this
implementation.
