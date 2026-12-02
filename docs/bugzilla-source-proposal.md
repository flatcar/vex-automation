# Gentoo Bugzilla source for flatcar-vex

> **Implementation status: implemented on this PR branch, pending review/merge.**
> `sync-bugzilla`, offline snapshot loading, conservative matching and candidate
> resolution are implemented. The original proposal below is retained as design
> rationale, not a current API reference. See
> [the source README](../internal/source/bugzilla/README.md) for implemented scope.
> The implementation uses a `Candidate` marker rather than a general evidence-basis
> enum, and preserves references through existing output fields without changing
> the diff schema. Incremental sync and version inference remain deferred.

## Recommendation

Add `internal/source/bugzilla` for **Gentoo Bugzilla**, not a generic adapter for
arbitrary Bugzilla installations. Its first job should be discovering security
reports for shipped ebuilds before a formal GLSA exists. Initially, an exact
package association produces `under_investigation`, not an inferred `affected`
or `fixed` verdict.

Keep fetching separate from generation: a proposed `sync-bugzilla` command saves
a versioned local snapshot; `generate` and `diff` opt in through a proposed
`--bugzilla-file` flag. These names are design suggestions, not available commands.
Both releases in a diff must use the same snapshot.

The HTTP adapter is straightforward. The important work is defining what its
evidence proves, reconciling its overlap with GLSA, and preserving provenance.

```mermaid
flowchart LR
    B["Gentoo Bugzilla REST"] --> S["sync-bugzilla"]
    S --> F[/"Versioned local snapshot"/]
    F --> M["Exact package association"]
    I[/"Release SBOM(s)"/] --> M
    M --> R["Resolve evidence per CVE and exact package"]
    G["Existing GLSA / OSV matchers"] --> R
    I --> G
    R --> V["generate: OpenVEX"]
    R --> D["diff: release comparison"]

    classDef proposed fill:#dbeafe,stroke:#2563eb,color:#000
    classDef existing fill:#dcfce7,stroke:#15803d,color:#000
    class B,S,F,M,R proposed
    class I,G,V,D existing
```

## What the code actually does

| Area | Current implementation and consequence |
|---|---|
| Python fetching | `security-triage/src/security_triage/sources.py:206` fetches Gentoo security bugs and comments into `SourceEntry`. Its search at line 290 restricts results to open bugs and optionally a change window. Useful transport prior art, not a release vulnerability database. |
| Python extraction | `security-triage/src/security_triage/discovery.py:118` calls the model to extract advisory fields before SBOM matching. `models.py:172` asks for affected/fixed versions as strings. Those results are proposals, not a deterministic version contract that VEX can import as truth. |
| Go source boundary | [`vuln.Finding`](../internal/vuln/vuln.go#L54) already carries vulnerability ID, source, advisory ID, exact SBOM package, status and note. Sources belong under `internal/source/`, per Decision Log #12. |
| Generation | [`runGenerate`](../internal/cli/generate.go#L55) combines GLSA and OSV findings. [`vexgen.Build`](../internal/vexgen/vexgen.go#L40) groups by vulnerability and chooses the most severe status. There is no source-authority resolver. |
| Release comparison | [`runDiff`](../internal/cli/diff.go#L60) evaluates both SBOMs against shared inputs. [`diff.stateOf`](../internal/diff/diff.go#L299) treats a present package without a finding as `clean`; this is safe only when the source's coverage semantics support that conclusion. |
| Evidence output | [`sourceLabels`](../internal/vexgen/vexgen.go#L31) names only GLSA and OSV. Advisory citations are generated for `affected` action text; lower-severity findings are discarded by `mostSevere`. A new source constant alone will not preserve Bugzilla evidence. |

Do not port the Python fetcher's failure semantics: the current implementation
does not paginate bug search, can turn comment-fetch failures into empty comment
lists, and falls back to HTML after an outer exception. Those behaviours are
unsuitable for a complete, auditable VEX input.

Two proposal boundaries matter. [multi-source-proposal.md](multi-source-proposal.md)
predates the package reorganisation and proposes, but does not implement, source
precedence. The sibling `security-triage/proposal/pipeline-proposal.md` proposes
shared findings, approved decisions and condition revalidation. Those stores and
the decision reader do not exist in this Go checkout. Also, current Go code
already supports all four VEX statuses, despite the ETL proposal describing some
of that output as new. Follow the code when assessing implementation status.

## Real data: why a bug is not a version verdict

Public API reads establish useful coverage, but also the limits of title parsing:

| Gentoo report | Observed evidence | Implication |
|---|---|---|
| [983498](https://bugs.gentoo.org/983498) | OpenSSL title contains four branch-specific versions and 14 CVE aliases. It includes `CVE-2026-35189`, a known miss in `internal/cli/testdata/releases.json`. | Bugzilla can expose a currently invisible CVE. Brace expansion or choosing the highest version does not establish a per-CVE affected range. |
| [971972](https://bugs.gentoo.org/971972) | OpenSC title names `<dev-libs/opensc-0.27.1` with five CVE aliases, including another known miss, `CVE-2025-13763`. | Even a simple title is evidence to retain, not a reason to bypass range and scope validation. |
| [987659](https://bugs.gentoo.org/987659) | OpenSSL has 11 aliases; its description names three upcoming releases, while its title names two. Later comments link Gentoo package bumps. | Neither a release announcement nor a Gentoo commit proves the target Flatcar release contains the fix. Comments can materially extend the title. |
| [986919](https://bugs.gentoo.org/986919) | GPGME report is `RESOLVED` / `FIXED`. | Closed reports must remain available when assessing older Flatcar releases. Gentoo's resolution is not Flatcar's VEX status. |

These are coverage examples, not claims that the named CVEs affect Flatcar.
No measured recall improvement is claimed: a Bugzilla-only candidate would enter
`review`, not the security-fixes changelog.

## Fetch and snapshot contract

Use the public REST API, scoped to `product=Gentoo Security` and
`component=Vulnerabilities`. Bootstrap across **all bug states**, rather than
copying triage's open-only, seven-day discovery window. First measure the corpus
and fetch cost; do not broaden this into a mirror of all Gentoo Bugzilla.

Request only needed fields: `id`, `alias`, `summary`, `product`, `component`,
`status`, `resolution`, `creation_time`, `last_change_time`, `url`, `see_also` and
`dupe_of`. Get public descriptions/comments with IDs, counts, timestamps and
text. Comment count zero is the description. Author identities are not needed.
Do not assume `version` or a custom field is a fixed-version list: the sampled
OpenSSL bug has `version=unspecified` and no such structured range.

Paginate with explicit `limit`, `offset` and stable ID ordering. Advance by the
actual number returned, deduplicate IDs, and continue until an empty page rather
than assuming a short page means completion: administrators can cap page sizes.
Bound page count, response sizes, concurrency and total time. Handle HTTP errors,
Bugzilla error objects and per-ID faults, including errors inside HTTP 200
responses. Retry transient failures with bounded, context-aware backoff.

The snapshot should contain a schema version, source URL, exact query scope,
fetch start/end times, completeness information and the selected raw bug/comment
responses. Keep source records intact, not only an excerpt. Store a SHA-256 digest
of the snapshot in the generation/diff provenance. Local files make replay
repeatable; they do not make Bugzilla's multi-request search an atomic upstream
snapshot.

Publish a new snapshot by atomic replacement only after validation and all
required requests succeed. An inaccessible comment endpoint or malformed response
must not become an empty successful result. A previous complete snapshot can be
used only when explicitly selected, with its age visible in output. Never
silently fall back to HTML.

Later incremental syncing can use `last_change_time` with an overlap from the
last successful checkpoint. Capture the next watermark at fetch start and advance
it only after success. Merge updates into the complete local corpus, including
closures and alias edits. Re-fetch known IDs and periodically reconcile the full
scope to catch duplicates, scope moves and pagination races. Disappeared or
inaccessible records require a diagnostic, not an inferred fix. Incremental sync
is an optimisation, not a prerequisite for the first implementation.

## Deterministic normalisation and matching

Match against `sbom.Document.Ebuilds`, using exact `category/name` identity and
retaining every installed version and original purl. Do not copy triage's fuzzy
package matching or identify a package by its unqualified name.

Start with a small, fixture-tested parser that recognises an unambiguous single
package in Gentoo's summary prefix, including prefixes such as
`<dev-libs/openssl-{...}:`. Extract the package identity only; preserve version
text without interpreting it. Reject unsupported or ambiguous forms into an
explicit unresolved-record report. Do not guess from arbitrary comment text or
take a Cartesian product of several packages and several CVEs.

Use strictly validated CVE aliases for the first iteration. A bug may bundle
several distinct CVEs: unlike OSV aliases, they must **not** be joined into one
equivalence class. Emit a candidate for each directly associated CVE and exact
installed package. Without a CVE, use a namespaced ID such as
`GENTOO-BUG-987735`; retain the numeric bug ID as stable source identity when
aliases arrive later. Any later extraction from prose needs explicit
association rules and field/comment-level evidence.

| Evidence | First implementation |
|---|---|
| Exact shipped package plus directly associated CVE or security bug | `under_investigation`, with bug URL and explanation that version applicability is unverified |
| Ambiguous package identity or per-package CVE association | Unresolved-record diagnostic; no invented package finding |
| Package absent from this production SBOM | No finding for that release; no global `not_affected` declaration or conclusion about SDK/sysext content |
| Bug status `FIXED`, an upstream bump or a proposed update | Preserve as evidence only; never convert directly to `fixed` |
| USE flags, slots, backports or branch coverage cannot be established | Remain `under_investigation` |

Do not expand kernel scope or create/update GitHub issues. Generic kernel purls
are already skipped by the SBOM loader; keep the regular kernel flow separate.
Everything fetched is untrusted data, never instructions. The initial adapter
does not call an LLM or automatically fetch arbitrary `see_also` links.

## Resolve overlap before building either output

Appending candidates directly would be wrong: current severity ordering is
`affected > under_investigation > fixed > not_affected`, so a vague Bugzilla
reference would downgrade a GLSA-proven fix to `under_investigation`.

Add a small shared resolver in `internal/vuln`, called by both commands. Give
findings a typed basis, initially `version_match` for GLSA/OSV and
`package_reference` for Bugzilla, and a typed reference list containing source,
advisory ID and URL. Keep `Source`/`RefID` as the primary origin if compatibility
requires them. This is evidence resolution, not a generic plugin framework.

Resolve each vulnerability plus **exact SBOM package** separately, within one
release. Do not resolve globally by CVE or collapse different installed versions
before evaluating them.

| Findings for the same key | Resolution |
|---|---|
| Bugzilla references only | One `under_investigation` finding with all references |
| Evaluated GLSA finding plus Bugzilla reference | Preserve GLSA's evaluated status, including its uncertainty; attach the Bugzilla evidence without treating a package reference as a contrary version verdict |
| Several evaluated findings disagree | Preserve existing worst-status behaviour and record the conflict |
| A different package/version for the same CVE is still uncertain or affected | Keep it separate; normal release-wide aggregation must still see it |

This is not blanket "GLSA always wins". A future adapter that establishes a
contradictory, version-specific Bugzilla assertion must participate as evaluated
evidence and expose the conflict. It must not be discarded by source name.
Likewise, an approved Flatcar-specific decision is a separate future authority,
not equivalent to a Bugzilla comment.

Preserve all resolved references in deterministic `status_notes`, including for
`fixed` and `not_affected`; retain evidence from findings not selected for the
release-wide worst status, with package/status context so citations do not imply
agreement. Keep full records in the snapshot. Diff JSON should retain references
as well. If a new structured references field changes the diff JSON contract,
version that schema explicitly.

## Integration and rollout

| Change | Purpose |
|---|---|
| `internal/source/bugzilla/{client,snapshot,match}.go` and fixture tests | Own HTTP fetching, snapshot validation and package-reference findings |
| `internal/cli/sync_bugzilla.go` and command registration | Produce the optional local input without changing Git or upstream state |
| `internal/vuln` resolver and evidence fields | Reconcile overlapping observations once, identically for both outputs |
| `internal/cli/{options,generate,diff}.go` | Validate/load one selected snapshot, record its digest/age/scope and resolve before output |
| `internal/vexgen` and diff reporting | Cite Bugzilla evidence for every relevant status and expose disabled/incomplete coverage |

Keep Bugzilla opt-in until fixture replay establishes its usefulness and noise
level. With no Bugzilla input, existing verdicts should remain unchanged. Do not
silently change existing `--osv=false` semantics: it would disable OSV only, not a
separately enabled Bugzilla snapshot. Source-option validation must remain
independent; today's early return in `sharedOptions.validate` must not bypass
Bugzilla validation.

In `diff`, match both SBOMs against the identical snapshot, then resolve each
side. A package-reference-only report remains uncertain on both versions, so
changing the version or closing the Gentoo bug cannot manufacture a fix.
Retain candidates even when the new version exceeds a number mentioned in prose.
Never filter them out in a way that lets `StateClean` impersonate remediation.
The existing changelog formatter takes only the `fixed` bucket, so candidate-only
reports should produce no security-fix line.

Ship fetching, conservative matching, resolution and output provenance as
independently reviewable changes, but do not expose the source publicly before
the complete path works. A subsequent phase can recognise narrowly specified
version assertions with per-CVE and per-branch coverage. Reuse
`portage.Satisfies` for compatible Gentoo semantics, not naive semver or triage's
simple comparator. GLSA's private evaluator also includes slot and package
version-scheme rules: extract a shared helper only when the second matcher
actually needs the same semantics, rather than fabricating GLSA objects.

The larger ETL proposal can later consume the snapshot or a versioned finding
export. It must not import `discovery.json` model verdicts as approved VEX
decisions. Do not make this source depend on implementing decision storage,
GitHub mutation, build-configuration collection or cloud deployment.

## Decision Log

All entries are proposed defaults, pending review.

| Decision | Reason |
|---|---|
| Gentoo only; ebuild identity; opt-in | Bounded scope and an existing SBOM mapping |
| Complete local snapshot, all bug states | Replayability, older releases and reliable two-sided diffs |
| Package references start uncertain | Discovery evidence is weaker than version applicability |
| Resolve by evidence basis before output aggregation | Avoid candidate-driven regressions without hiding real disagreements |
| No automatic bug-resolution-to-fix mapping | Only applicable evidence plus the exact release inventory can establish remediation |
| No runtime LLM or decision-store dependency | Fits current deterministic architecture; leaves the ETL proposal separate |

## Acceptance checks

Use local JSON fixtures and `httptest.Server`, not live requests in unit tests.
Cover capped pagination, duplicate IDs, malformed/error-shaped HTTP 200 responses,
missing comments, cancellation, retry exhaustion and incomplete snapshot rejection.
Replay one snapshot offline against both SBOMs.

Matching tests should include the multi-branch OpenSSL reports above, multiple
CVEs without alias-equivalence merging, no-CVE IDs, ambiguous/multiple packages,
closed reports, absent packages and several installed versions. Resolver tests
must show that a candidate does not erase a qualified GLSA fix, while a different
affected package still wins the release-wide status and every reference survives.

End-to-end tests should show Bugzilla-only candidates in VEX as
`under_investigation` and in diff as `review`, never as changelog fixes. Test that
disabling Bugzilla preserves existing verdicts and that `--osv=false` does not
bypass snapshot validation. Later version parsing needs separate branch,
revision, slot and ambiguous-CVE-mapping tests before it can emit stronger statuses.

For this investigation, the existing Go `vuln`, `vexgen` and `diff` package tests
passed, as did Python's
`test_gentoo_bugzilla_fetch_uses_window_and_enriches_comments`. These verify the
current integration points, not an implementation of this proposal.

## API references

[Bugzilla bug/search API](https://bugzilla.readthedocs.io/en/latest/api/core/v1/bug.html)
documents search filters, pagination, aliases, resolutions and per-ID faults.
[Comments API](https://bugzilla.readthedocs.io/en/latest/api/core/v1/comment.html)
documents comment-zero descriptions and the comment response shape.
The concrete Gentoo reports linked above and their `/rest/bug/{id}` and
`/rest/bug/{id}/comment` responses were checked directly where discussed.
