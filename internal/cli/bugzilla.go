package cli

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/flatcar/vex-automation/internal/source/bugzilla"
	"github.com/spf13/cobra"
)

func newSyncBugzillaCmd() *cobra.Command {
	var output, baseURL string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "sync-bugzilla",
		Short: "Save a complete local snapshot of public Gentoo security bugs",
		Long: `sync-bugzilla downloads all public Gentoo Security/Vulnerabilities bugs,
including resolved reports, and their public comments. It replaces the output
only after the whole fetch succeeds. Pass the snapshot to generate or diff
with --bugzilla-file. Package references remain under_investigation unless an
existing evaluated advisory establishes the status for that exact package.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if timeout < 0 || output == "" {
				return fmt.Errorf("--timeout must be >= 0 and --output must not be empty")
			}
			ctx, cancel := withTimeout(cmd.Context(), timeout)
			defer cancel()
			snapshot, err := (&bugzilla.Client{BaseURL: baseURL}).Fetch(ctx)
			if err != nil {
				return err
			}
			if err := snapshot.Save(output); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Saved Gentoo Bugzilla snapshot to %s (%d reports)\n", output, len(snapshot.Bugs))
			return err
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "bugzilla-data.json", "local snapshot file to create or replace")
	cmd.Flags().StringVar(&baseURL, "base-url", bugzilla.DefaultBaseURL, "Gentoo Bugzilla REST base URL (override for a mirror or tests)")
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Minute, "maximum fetch time (0 means no limit)")
	return cmd
}

type bugzillaInput struct {
	snapshot   bugzilla.Snapshot
	digest     string
	unresolved int
}

func (o *sharedOptions) loadBugzilla() (*bugzillaInput, error) {
	if o.bugzillaFile == "" {
		return nil, nil
	}
	snapshot, digest, err := bugzilla.Load(o.bugzillaFile)
	if err != nil {
		return nil, err
	}
	input := &bugzillaInput{snapshot: snapshot, digest: digest}
	_, unresolved := snapshot.Match(nil)
	input.unresolved = len(unresolved)
	if len(unresolved) > 0 {
		slog.Warn("Bugzilla reports with unresolved package identities; full reports remain in the snapshot", "reports", len(unresolved))
	}
	for _, report := range unresolved {
		slog.Info("Bugzilla report has unresolved package identity", "bug_id", report.BugID, "reason", report.Reason)
	}
	return input, nil
}

func (input *bugzillaInput) describe() string {
	description := fmt.Sprintf("Gentoo Bugzilla %s/%s at %s, fetched %s, sha256:%s",
		input.snapshot.Product, input.snapshot.Component, input.snapshot.BaseURL,
		input.snapshot.Completed.Format(time.RFC3339), input.digest)
	if input.unresolved > 0 {
		description += fmt.Sprintf("; unresolved package identities: %d (see snapshot)", input.unresolved)
	}
	return description
}
