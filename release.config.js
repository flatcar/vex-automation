// semantic-release: computes the next version from Conventional Commits on
// main, commits the CHANGELOG.md update straight to main, tags vX.Y.Z and
// creates the GitHub Release. goreleaser then attaches the build artifacts
// in the same workflow run (.github/workflows/release.yml).

// The default Angular parser ignores `type!:` headers. Recognise them as
// breaking changes, as release-please did, so a `feat!:` / `fix(cli)!:` PR
// title alone triggers a major release and shows up in the release notes.
const parserOpts = {
  breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/,
};

const config = {
  branches: ['main'],

  plugins: [
    ['@semantic-release/commit-analyzer', { parserOpts }],
    ['@semantic-release/release-notes-generator', { parserOpts }],
    [
      '@semantic-release/changelog',
      {
        changelogFile: 'CHANGELOG.md',
        // Keeps the existing header on top of the file.
        changelogTitle:
          '# Changelog\n\n' +
          'All notable changes to this project will be documented in this file.\n\n' +
          'The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)\n' +
          'and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).',
      },
    ],
    [
      '@semantic-release/git',
      {
        assets: ['CHANGELOG.md'],
        message: 'chore(Release 🚀): ${nextRelease.version} [skip ci]\n\n${nextRelease.notes}',
      },
    ],
    [
      '@semantic-release/github',
      {
        successComment: false,
        failComment: false,
        releasedLabels: false,
      },
    ],
    [
      '@semantic-release/exec',
      {
        // Runs after @semantic-release/git has pushed the release commit and
        // before the tag is pushed. Without the pause GitHub sometimes rejects
        // the tag push ("missing necessary objects") because it has not caught
        // up with the commit pushed half a second earlier.
        prepareCmd: 'sleep 10',
        // Tells the workflow which tag to build with goreleaser.
        successCmd: 'echo "tag=v${nextRelease.version}" >> "$GITHUB_OUTPUT"',
      },
    ],
  ],
};
module.exports = config;
