# bugzilla

Public Gentoo security reports can precede a GLSA or never receive one. This
package associates them with shipped ebuilds, but never infers affected or fixed
versions from report text, bug status or resolution.

| File | Responsibility |
|---|---|
| `client.go` | Fetch public reports and comments through the REST API |
| `snapshot.go` | Decode, validate, load and atomically save complete snapshots |
| `summary.go` | Resolve a summary to one unambiguous package identity |
| `match.go` | Match installed packages, reconcile duplicate CVE aliases and emit candidates |

## Snapshot lifecycle

`sync-bugzilla` captures all public `Gentoo Security` / `Vulnerabilities` bugs,
including resolved reports. Search advances by ascending ID; comments use batches
of 50 with four requests in flight. Existing retryablehttp and errgroup
dependencies provide retries, cancellation and bounded concurrency. A snapshot
captures a public view, not an atomic upstream database export.

REST responses and local snapshots require aliases and comment text, count and
privacy fields. Missing or null values fail; explicit `[]`, `""`, `0` and `false`
are valid. Reports also require a nonempty status and explicit resolution, URL,
`see_also` and duplicate-target fields, whose empty or null values are valid.
Failed requests, API faults or incomplete data fail the sync.

Only a complete, validated snapshot replaces the previous file. Saving creates
parent directories, preserves existing permission mode bits and enforces the
reader's 512 MiB limit. Replacement inherits ownership from the creating process
and parent directory, as with GLSA replacement. On Unix, use a setgid parent for
shared-group readers. New files are owner-readable/writable only.

`generate` and `diff` opt in with `--bugzilla-file`; loading is offline and both
diff sides use the same snapshot. Output `tooling` records the source, fetch
time, SHA-256 and unresolved-report count, or explicitly records that Bugzilla
is disabled. Full reports remain in the snapshot.
`--verbose` logs each unresolved report's ID and reason.

## Package identity, not applicability

The parser normalizes Unicode whitespace, then validates the prefix before the
colon-and-whitespace delimiter (or terminal colon), retaining slot colons, then
checks the summary for conflicting package references. It accepts known Gentoo
category families and package names without dots, following
[PMS 3.1.2](https://projects.gentoo.org/pms/9/pms.html#package-names).
Complete, whitespace-free version suffixes or brace-delimited version lists use
the existing Portage parser. A leading operator requires a recognized
version. Unknown prefix words, split versions, package-name brace expansions and
multi-package reports stay unresolved.

HTTP(S) URLs are excluded up to whitespace or a closing delimiter, preserving
adjacent package references, including after curly quotes. Qualified package
references start at word boundaries, so slash-separated vulnerability/CVE prose
is not a package. Repeated references to the same package are allowed. A list
following a qualified reference, or the prefix package's bare name, must continue
with that same package. Preceding list items must also name that package, and bare
names are compared case-insensitively. Bare-name brace expansions such as
`zlib{,-ng}` remain ambiguous; version lists such as `zlib-{1.2,1.3}` remain valid.
Connectors include case-insensitive `and`, `or`, `and/or`, `as well as`,
`along with`, `alongside`, `plus`
and `, ; / & + |`; parentheses and intervening versions do not hide a list.
Compact comma lists preserve brace-delimited versions. Unsupported version-like
tokens remain unresolved. Slot/subslot suffixes such as `:0/3` do not affect package
identity or hide a following list. Detached slot tokens remain unresolved.
Brackets, ASCII/curly quotes, possessives and backticks do not hide list items.
Bare slot operators
(`:=`, `:*`) and comparison operators preserve list checks; wildcard tails and
version introducers such as `versions 1.2`, `>=v1.2` or `up to 1.2` remain
unresolved, including detached braces, `before` and numeric ranges, and after a
consumed comparison operator. `all versions`, `onwards` and `older than`
are also unsupported.
Numeric `from`, `between` and `below` clauses, including after `versions`,
remain unresolved. Unknown parenthetical qualifiers immediately before a list
do not establish package identity and leave that report unresolved.
The explicit `affects` cue, with an optional colon (no following space required),
must name the same package, even when the prefix package is not repeated elsewhere.
Thus `sys-libs/zlib: out-of-bounds read/write` is accepted, but
`dev-libs/openssl: affects openssl-1.2 and libressl` is unresolved.

Each CVE alias produces a separate candidate; reports without one use
`GENTOO-BUG-<id>`. An alias-free duplicate can reuse CVEs from its linked report
only through a same-package chain in this snapshot. Missing, cyclic or ambiguous
targets retain the fallback. Each report keeps its own reference.
Alias-chain resolution is skipped when the package has no installed matches;
unresolved-summary diagnostics are still collected.
Alias results, including missing/cyclic fallbacks, are reused within each match
to avoid repeatedly parsing shared chain tails.

Every match is an `under_investigation` candidate. `vuln.Resolve` attaches it to
evaluated findings only for the same vulnerability and exact installed package,
retaining references without weakening a GLSA verdict. Uncovered candidates
remain uncertain and cannot create security-fix changelog entries.

Snapshots contain public text. Nothing executes it, calls an LLM, follows
advisory links or writes to Bugzilla/GitHub. Incremental sync, version inference
and maintainer-decision import remain out of scope.
