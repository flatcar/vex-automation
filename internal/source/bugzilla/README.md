# bugzilla

Public Gentoo security reports often precede a GLSA or never receive one.
This source associates those reports with exact ebuild packages in a release
SBOM. It does not interpret prose as affected/fixed ranges.

`sync-bugzilla` saves all public `Gentoo Security` / `Vulnerabilities` bugs,
including resolved reports, with their public comments. Search advances by
ascending bug ID rather than shifting result offsets;
comments are fetched in batches of 50 with four requests in flight. Failed
requests, missing response fields and Bugzilla API faults fail the sync. Only a
complete, validated snapshot replaces the previous file. A snapshot is a captured
public view, not an atomic upstream database export.
REST responses and local snapshots reject missing or null aliases and comment
text, count or privacy flags. Explicit empty arrays/text, zero counts and false
privacy flags are valid. Reports require a nonempty status and explicit resolution,
URL, `see_also` and duplicate-target fields; their empty or null values remain valid.
Saving creates missing parent directories, preserves
existing file permissions and rejects snapshots above the reader's 512 MiB limit
before replacement. New snapshots are readable only by their owner.

`generate` and `diff` opt in with `--bugzilla-file`. Loading is offline and both
diff sides use the same snapshot. Output `tooling` records its source, fetch time,
SHA-256 and count of reports whose package names could not be resolved. The full
reports remain in the snapshot rather than filling output metadata with IDs.
Without the flag, Bugzilla is disabled, explicitly recorded in `tooling`.

Matching accepts one unambiguous `category/package` summary prefix, optionally
with a complete Gentoo version or version list. Portage's existing parser
recognises version syntax; it does not establish applicability. Package-name
brace expansions and multiple-package reports stay unresolved. Direct CVE aliases
produce separate findings; a report without one uses `GENTOO-BUG-<id>`.
An alias-free duplicate can reuse CVE aliases from an explicitly linked report
in the same snapshot only when each report in the link chain unambiguously
names the same package. Existing CVE aliases are preserved. Missing, cyclic or
different/unclear-package targets retain the namespaced fallback; duplicate
links never establish applicability or a fixed verdict. Each report retains its
own supporting reference.
Before the summary's colon, only recognized version/operator tokens, package
connectors and repeated references to the same qualified package are accepted.
Other prefix words stay unresolved rather than silently narrowing package scope.
The prefix and additional-package scan use the same known Gentoo category
families. Unsupported prefixes stay unresolved. URL paths and slash-separated
vulnerability/CVE prose are not additional packages; brace-led package lists are.
Category matches start at word boundaries, not within prose words.
Repeated references to the same package are not ambiguous. Abbreviated package
lists such as `dev-libs/openssl and libressl` stay unresolved.
This includes connectors after version text and split/unsupported brace lists.
Connectors are case-insensitive, may be parenthesized and may follow a version's
comma, slash, ampersand, plus or pipe without intervening whitespace. Package brace
expansions remain ambiguous even when they contain whitespace after the colon.
An explicit connector immediately after a qualified package mention must lead
to the same qualified package, including after the colon and across parentheses.
Recognized version/operator tokens between the mention and connector do not hide
that package-list check; prefix and suffix checks share the same version parser.
Abbreviated names stay unresolved; ordinary vulnerability prose without that
list pattern does not.
Version-attached package connectors in the first token also stay unresolved.
An operator-led package token must contain a recognized version suffix;
unsupported versions such as `<dev-db/mysql-8.0.x` stay unresolved rather than
silently becoming a different package name.
A version separated from a trailing package hyphen stays unresolved, not a
different package; only complete, whitespace-free version suffixes are accepted.

Every match is an `under_investigation` candidate, regardless of bug resolution
or installed version. `vuln.Resolve` attaches candidates to evaluated findings
only for the same vulnerability and exact installed package, retaining references
without weakening a GLSA-established fix. Uncovered candidates remain uncertain,
so they cannot generate a security-fix changelog entry.

The existing `hashicorp/go-retryablehttp` dependency handles retries and
cancellation; `errgroup` limits comment-fetch concurrency, and the standard
library handles JSON, URLs and files. A dedicated Bugzilla REST client was
evaluated, but its `GetBug`/`GetComments` APIs have no context parameter and would
not remove our pagination, completeness or snapshot logic.

Snapshots contain public upstream text. Nothing executes it, calls an LLM,
follows arbitrary advisory links or writes to Bugzilla/GitHub. There is no
incremental sync, automatic version inference or maintainer-decision import.
