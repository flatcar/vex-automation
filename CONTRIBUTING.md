Welcome! We're so glad you're here and interested in contributing to Flatcar! 💖

Whether you're fixing a bug, adding a feature, or improving docs — we appreciate you!

For more detailed guidelines (finding issues, community meetings, PR lifecycle, commit message format, and more), check out the [main Flatcar CONTRIBUTING guide](https://github.com/flatcar/Flatcar/blob/main/CONTRIBUTING.md).

If you want to file an issue for any Flatcar repository, please use the [central Flatcar issue tracker](https://github.com/flatcar/Flatcar/issues).

---

## Repository Specific Guidelines

Any guidelines specific to this repository that are not covered in the main contribution guide will be listed here.

<!-- Add repo-specific guidelines below this line -->

This project is written in Go. See [`docs/plan.md`](./docs/plan.md) for the architecture,
tech stack, and phased roadmap before proposing changes. Run `make check` before opening a
pull request — it runs the same format/lint/vet/test checks as CI. Run `make help` to see
all available targets.

### PR titles must follow Conventional Commits

This repository uses [semantic-release](https://github.com/semantic-release/semantic-release) to
automate versioning, `CHANGELOG.md` generation, and releases from commit history on `main`.
For that to work, your **PR title** must follow the
[Conventional Commits](https://www.conventionalcommits.org/) format, e.g.:

```
feat: add OSV.dev source matching
fix(cli): reject negative --osv-timeout values
docs: document the release automation
```

The PR title is checked automatically by `.github/workflows/pr-title-lint.yml` and is what
semantic-release parses to decide the next version bump (`feat` → minor, `fix` → patch,
`!`/`BREAKING CHANGE` → major) and to write the changelog entry. Individual commits within
your branch can be messy (`wip`, `address review`, etc.) — only the PR title matters.

### Merge strategy exception: squash merge only

Unlike most Flatcar repositories, which merge PRs as merge commits (the org default,
configured in [`safe-settings-admin`](https://github.com/flatcar/safe-settings-admin)),
**this repository is configured for squash-merge only** (see
[`.github/repos/vex-automation.yml`](https://github.com/flatcar/safe-settings-admin/blob/main/.github/repos/vex-automation.yml)
in that repo). This is required so each PR lands on `main` as exactly one commit whose
message is the PR title, which is what semantic-release parses per release. If this repo's
merge settings ever look "wrong" compared to other Flatcar repos, this is why.

### How the release automation works

There is no Release PR. Every push to `main` runs
[`.github/workflows/release.yml`](./.github/workflows/release.yml), configured by
[`release.config.js`](./release.config.js):

1. semantic-release computes the next version from the commits since the last `vX.Y.Z` tag.
   If none of them is releasable, the run ends there.
2. It commits the `CHANGELOG.md` update straight to `main` as
   `chore(Release 🚀): X.Y.Z [skip ci]`, tags it `vX.Y.Z` and creates the GitHub Release with
   generated notes.
3. In the same run, `goreleaser` builds and attaches release archives and `.deb`/`.rpm`/Arch
   packages to that release (see `.goreleaser.yaml`).

semantic-release runs as the `flatcar-infra` bot user with its token (`BOT_PR_TOKEN`
organization secret), because that user bypasses the branch protection ruleset on `main`
(configured in `flatcar/safe-settings-admin`), the same setup `flatcar/scripts` uses. The
default `GITHUB_TOKEN` can't push to `main`. No workflow is triggered by tags, so the bot's tag
push doesn't build the release twice, and the `[skip ci]` release commit doesn't start a new
run.

If `goreleaser` fails after the tag exists, rerun it for that tag with the workflow's manual
"Run workflow" button (`tag` input).

Every PR merged to `main` with a releasable `feat:`/`fix:`/etc. title is therefore released
on its own, straight away. Changes with non-releasing types (`docs:`, `chore:`, `ci:`, ...)
wait for the next releasable one.