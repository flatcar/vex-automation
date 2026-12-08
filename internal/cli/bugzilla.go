package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/flatcar/vex-automation/internal/sbom"
	"github.com/flatcar/vex-automation/internal/source/bugzilla"
	"github.com/spf13/cobra"
)

type syncBugzillaOptions struct {
	sbomPaths []string
	output    string
	baseURL   string
	timeout   time.Duration
	maxAge    time.Duration
}

func newSyncBugzillaCmd() *cobra.Command {
	var options syncBugzillaOptions
	cmd := &cobra.Command{
		Use:   "sync-bugzilla",
		Short: "Cache Gentoo security-report metadata for release SBOMs",
		Long: `sync-bugzilla searches public Gentoo security-report titles for the
ebuild packages in --sbom. Repeat --sbom for both releases of a diff.
It fetches metadata only, including resolved reports, never comments.

Gentoo's public REST searches are blocked by its bot policy. To fetch, set
--base-url to a source that permits automated searches. No exception is assumed.
A matching snapshot younger than --max-age is reused without network requests.
Pass --max-age=0 to refresh it, including after a snapshot schema change.
Failed searches leave the previous file untouched.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSyncBugzilla(cmd, options)
		},
	}
	cmd.Flags().StringArrayVar(&options.sbomPaths, "sbom", nil, "release SPDX SBOM (required; repeat for both sides of a diff)")
	cmd.Flags().StringVarP(&options.output, "output", "o", "bugzilla-data.json", "local snapshot file to create or replace")
	cmd.Flags().StringVar(&options.baseURL, "base-url", bugzilla.DefaultBaseURL, "Bugzilla source URL (fetching requires a source permitting automated searches)")
	cmd.Flags().DurationVar(&options.timeout, "timeout", 15*time.Minute, "maximum search time (0 means no limit)")
	cmd.Flags().DurationVar(&options.maxAge, "max-age", 24*time.Hour, "reuse a matching cache younger than this (0 forces refresh)")
	_ = cmd.MarkFlagRequired("sbom")
	return cmd
}

func runSyncBugzilla(cmd *cobra.Command, options syncBugzillaOptions) error {
	switch {
	case options.timeout < 0:
		return fmt.Errorf("--timeout must be >= 0")
	case options.maxAge < 0:
		return fmt.Errorf("--max-age must be >= 0")
	case options.output == "":
		return fmt.Errorf("--output must not be empty")
	}
	options.baseURL = strings.TrimRight(options.baseURL, "/")
	if options.baseURL == "" {
		options.baseURL = bugzilla.DefaultBaseURL
	}
	sourceURL, err := bugzilla.ParseBaseURL(options.baseURL)
	if err != nil {
		return err
	}
	options.baseURL = sourceURL.String()
	// Search the union once, not separately for each release of a diff.
	var packages []sbom.Package
	for _, path := range options.sbomPaths {
		document, err := sbom.Load(path)
		if err != nil {
			return err
		}
		packages = append(packages, document.Ebuilds...)
	}
	searchNames := slices.Sorted(maps.Keys(sbom.EbuildsByName(packages)))
	if len(searchNames) == 0 {
		return fmt.Errorf("SBOMs contain no ebuild packages to search for")
	}
	var previousSnapshot *bugzilla.Snapshot
	if options.maxAge > 0 {
		cachedSnapshot, _, cacheErr := bugzilla.Load(options.output)
		if cacheErr != nil && !errors.Is(cacheErr, os.ErrNotExist) {
			return fmt.Errorf("%w (use --max-age=0 to replace this cache)", cacheErr)
		}
		cacheAge := time.Since(cachedSnapshot.Fetched)
		cacheIsFresh := cacheAge >= 0 && cacheAge < options.maxAge
		sourceMatches := false
		if cacheErr == nil {
			cachedURL, err := bugzilla.ParseBaseURL(cachedSnapshot.BaseURL)
			if err != nil {
				return err
			}
			sourceMatches = cachedURL.String() == options.baseURL
		}
		if cacheErr == nil && sourceMatches && cacheIsFresh {
			missingNames := cachedSnapshot.MissingPackages(searchNames)
			if len(missingNames) == 0 {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "Using Bugzilla cache %s (%d reports; no requests)\n", options.output, len(cachedSnapshot.Bugs))
				return err
			}

			// Reuse existing records, asking upstream only about new packages.
			searchNames = missingNames
			previousSnapshot = &cachedSnapshot
		}
	}

	ctx, cancel := withTimeout(cmd.Context(), options.timeout)
	defer cancel()
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Searching Gentoo Bugzilla for %d packages (metadata only; sequential, 5-second pauses; no retries)...\n", len(searchNames))
	client := bugzilla.Client{BaseURL: options.baseURL}
	snapshot, err := client.Fetch(ctx, searchNames)
	if err != nil {
		return err
	}
	if previousSnapshot != nil {
		snapshot.Extend(*previousSnapshot)
	}
	if err := snapshot.Save(options.output); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Saved Bugzilla snapshot to %s (%d reports, %d packages)\n", options.output, len(snapshot.Bugs), len(snapshot.Packages))
	return err
}

type bugzillaInput struct {
	snapshot bugzilla.Snapshot
	matcher  bugzilla.Matcher
	digest   string
}

func (options *sharedOptions) loadBugzilla(documents ...sbom.Document) (*bugzillaInput, error) {
	if options.bugzillaFile == "" {
		return nil, nil
	}
	snapshot, digest, err := bugzilla.Load(options.bugzillaFile)
	if err != nil {
		return nil, err
	}
	for _, document := range documents {
		names := slices.Sorted(maps.Keys(sbom.EbuildsByName(document.Ebuilds)))
		missingNames := snapshot.MissingPackages(names)
		if len(missingNames) > 0 {
			return nil, fmt.Errorf("bugzilla snapshot does not cover SBOM %q: %d missing packages (including %s); rerun sync-bugzilla with --sbom for every compared release",
				document.Name, len(missingNames), missingNames[0])
		}
	}
	input := &bugzillaInput{
		snapshot: snapshot,
		matcher:  snapshot.Prepare(),
		digest:   digest,
	}
	if len(input.matcher.Unresolved) > 0 {
		slog.Warn("Bugzilla reports with unresolved package identities; full metadata remains in the snapshot", "reports", len(input.matcher.Unresolved))
	}
	for _, report := range input.matcher.Unresolved {
		slog.Info("Bugzilla report has unresolved package identity", "bug_id", report.BugID, "reason", report.Reason)
	}
	return input, nil
}

func (input *bugzillaInput) describe() string {
	return fmt.Sprintf("Gentoo Bugzilla %s/%s at %s, fetched %s, sha256:%s; title searches for %d packages; unresolved package identities: %d (see snapshot)",
		bugzilla.Product, bugzilla.Component, input.snapshot.BaseURL,
		input.snapshot.Fetched.Format(time.RFC3339), input.digest, len(input.snapshot.Packages), len(input.matcher.Unresolved))
}
