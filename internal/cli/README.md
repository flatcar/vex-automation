# cli

The commands, and the only package that ties the others together.

`sync-glsa` clones or updates Gentoo's GLSA repository into a local directory
(`glsa.SyncWithMaxAge`). Fresh, clean mirrors can be reused without fetching;
`--max-age=0` always refreshes. It is a separate step so that `generate` and `diff` work offline for Gentoo
data and two runs on the same day see exactly the same advisories.

`sync-bugzilla` requires release SBOMs and caches scoped security-report metadata,
without comments. Public Gentoo REST searches are blocked by its bot policy;
fetching requires a permitted source via `--base-url`. Existing snapshots remain
usable offline. Fresh covering caches make no requests; refreshes are batched,
sequential, paced and never automatically retried. `--bugzilla-file` enables that
input for `generate` and `diff`, independently of OSV. Both inventories must be
covered by the snapshot; report identities are prepared once and reused.
Provenance and unresolved counts are recorded in `tooling`, with no network
fallback during generation. See the [source contract](../source/bugzilla).

`generate` answers "which known vulnerabilities affect this release?" for one SBOM:

```mermaid
sequenceDiagram
    participant C as cli (generate)
    participant S as sbom
    participant G as source/glsa
    participant O as source/osv
    participant V as vexgen

    C->>S: Load the SBOM
    S-->>C: ebuilds, modules, skipped packages
    C->>G: LoadDir, then Match the ebuilds
    G-->>C: findings
    C->>O: Match the modules (cache, OSV.dev on miss)
    O-->>C: more findings
    C->>V: Build the document
    V-->>C: OpenVEX JSON
```

`diff` answers "what did the newer release fix?". It loads and matches two SBOMs the same
way, against the same GLSA directory and one OSV.dev query for both sides
(`sharedOptions.matchOSV`). If the data were fetched separately, a new advisory would look
like a change between the releases. Then it rechecks curl (see
[`source/osv`](../source/osv)) and hands both sides to [`diff`](../diff).

Both commands persist OSV query results and advisory GETs using the shared
`--osv-cache-dir` and `--osv-cache-max-age` settings. See the
[cache contract](../source/osv) for identity, freshness and error behavior.

The curl recheck only runs in `diff`: Gentoo's curl GLSAs bundle years of CVEs under one
range, so without it the changelog would list CVEs as newly fixed that the previous
release had fixed long ago. It needs OSV.dev, so `--osv=false` skips it.

With `--osv=false`, golang/cargo packages are not checked. `generate` records that in the
document's `tooling` field; `diff` drops those packages from the comparison, because with
no findings they would all look clean, and sets `not_checked.osv_disabled`. Unparseable
GLSA files fail the run unless `--allow-glsa-errors` is set, and then `tooling` records
how many were skipped.

The product ID that every VEX statement applies to is derived from the SBOM name, e.g.
`pkg:generic/flatcar-container-linux@4593.2.4?channel=stable` (`deriveProductID`).

`testdata/releases.json` holds real, hand-written release notes; the tests check that
`diff` drafts the same security fixes from the real SBOMs.
