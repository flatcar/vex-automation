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
	paths           []string
	output, baseURL string
	timeout, maxAge time.Duration
}

func newSyncBugzillaCmd() *cobra.Command {
	var opts syncBugzillaOptions
	cmd := &cobra.Command{
		Use:   "sync-bugzilla",
		Short: "Cache Gentoo security-report metadata for release SBOMs",
		Long: `sync-bugzilla searches public Gentoo security-report titles for the
ebuild packages in --sbom. Repeat --sbom for both releases of a diff.
It fetches metadata only, including resolved reports, never comments.

A matching snapshot younger than --max-age is reused without network requests.
Pass --max-age=0 to refresh it, including after a snapshot schema change.
Failed searches leave the previous file untouched.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSyncBugzilla(cmd, opts)
		},
	}
	cmd.Flags().StringArrayVar(&opts.paths, "sbom", nil, "release SPDX SBOM (required; repeat for both sides of a diff)")
	cmd.Flags().StringVarP(&opts.output, "output", "o", "bugzilla-data.json", "local snapshot file to create or replace")
	cmd.Flags().StringVar(&opts.baseURL, "base-url", bugzilla.DefaultBaseURL, "Gentoo Bugzilla REST base URL (override for a mirror or tests)")
	cmd.Flags().DurationVar(&opts.timeout, "timeout", 15*time.Minute, "maximum search time (0 means no limit)")
	cmd.Flags().DurationVar(&opts.maxAge, "max-age", 24*time.Hour, "reuse a matching cache younger than this (0 forces refresh)")
	_ = cmd.MarkFlagRequired("sbom")
	return cmd
}

func runSyncBugzilla(cmd *cobra.Command, opts syncBugzillaOptions) error {
	if opts.timeout < 0 || opts.maxAge < 0 || opts.output == "" {
		return fmt.Errorf("--timeout and --max-age must be >= 0; --output must not be empty")
	}
	var packages []sbom.Package
	for _, path := range opts.paths {
		document, err := sbom.Load(path)
		if err != nil {
			return err
		}
		packages = append(packages, document.Ebuilds...)
	}
	names := slices.Sorted(maps.Keys(sbom.EbuildsByName(packages)))
	if len(names) == 0 {
		return fmt.Errorf("SBOMs contain no ebuild packages to search for")
	}
	var previous *bugzilla.Snapshot
	if opts.maxAge > 0 {
		cached, _, err := bugzilla.Load(opts.output)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w (use --max-age=0 to replace this cache)", err)
		}
		age := time.Since(cached.Fetched)
		if err == nil && cached.BaseURL == strings.TrimRight(opts.baseURL, "/") && age >= 0 && age < opts.maxAge {
			missing := cached.MissingPackages(names)
			if len(missing) == 0 {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Using Bugzilla cache %s (%d reports; no requests)\n", opts.output, len(cached.Bugs))
				return err
			}
			names, previous = missing, &cached
		}
	}
	ctx, cancel := withTimeout(cmd.Context(), opts.timeout)
	defer cancel()
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Searching Gentoo Bugzilla for %d packages (metadata only; sequential, 5-second pauses; no retries)...\n", len(names))
	snapshot, err := (&bugzilla.Client{BaseURL: opts.baseURL}).Fetch(ctx, names)
	if err != nil {
		return err
	}
	if previous != nil {
		snapshot.Extend(*previous)
	}
	if err := snapshot.Save(opts.output); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Saved Bugzilla snapshot to %s (%d reports, %d packages)\n", opts.output, len(snapshot.Bugs), len(snapshot.Packages))
	return err
}

type bugzillaInput struct {
	snapshot bugzilla.Snapshot
	matcher  bugzilla.Matcher
	digest   string
}

func (o *sharedOptions) loadBugzilla(documents ...sbom.Document) (*bugzillaInput, error) {
	if o.bugzillaFile == "" {
		return nil, nil
	}
	snapshot, digest, err := bugzilla.Load(o.bugzillaFile)
	if err != nil {
		return nil, err
	}
	for _, document := range documents {
		names := slices.Sorted(maps.Keys(sbom.EbuildsByName(document.Ebuilds)))
		if len(snapshot.MissingPackages(names)) > 0 {
			return nil, fmt.Errorf("bugzilla snapshot does not cover this release's ebuilds; rerun sync-bugzilla with --sbom for every compared release")
		}
	}
	input := &bugzillaInput{snapshot: snapshot, matcher: snapshot.Prepare(), digest: digest}
	if len(input.matcher.Unresolved) > 0 {
		slog.Warn("Bugzilla reports with unresolved package identities; full metadata remains in the snapshot", "reports", len(input.matcher.Unresolved))
	}
	for _, report := range input.matcher.Unresolved {
		slog.Info("Bugzilla report has unresolved package identity", "bug_id", report.BugID, "reason", report.Reason)
	}
	return input, nil
}

func (input *bugzillaInput) describe() string {
	description := fmt.Sprintf("Gentoo Bugzilla %s/%s at %s, fetched %s, sha256:%s; title searches for %d packages",
		bugzilla.Product, bugzilla.Component, input.snapshot.BaseURL,
		input.snapshot.Fetched.Format(time.RFC3339), input.digest, len(input.snapshot.Packages))
	if len(input.matcher.Unresolved) > 0 {
		description += fmt.Sprintf("; unresolved package identities: %d (see snapshot)", len(input.matcher.Unresolved))
	}
	return description
}
