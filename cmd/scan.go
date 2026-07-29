package cmd

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/zricethezav/gitleaks/v8/cmd/scm"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

// sourceFromArgs returns the path to scan, defaulting to the current directory.
func sourceFromArgs(args []string) string {
	if len(args) == 1 && args[0] != "" {
		return args[0]
	}
	return "."
}

// scanDirectory scans |path| by treating it as a plain directory or file.
// Errors are logged rather than fatal, so that a partial report can be written.
func scanDirectory(cmd *cobra.Command, detector *detect.Detector, cfg *config.Config, path string) ([]report.Finding, error) {
	findings, err := detector.DetectSource(
		cmd.Context(),
		&sources.Files{
			Config:          cfg,
			FollowSymlinks:  detector.FollowSymlinks,
			MaxFileSize:     detector.MaxTargetMegaBytes * 1_000_000,
			Path:            path,
			Sema:            detector.Sema,
			MaxArchiveDepth: detector.MaxArchiveDepth,
		},
	)
	if err != nil {
		logging.Error().Err(err).Msg("failed to scan directory")
	}
	return findings, err
}

// scanGit scans the output of |gitCmd|, using |platform| to generate links.
// Errors are logged rather than fatal, so that a partial report can be written.
func scanGit(cmd *cobra.Command, detector *detect.Detector, gitCmd *sources.GitCmd, platform scm.Platform, source string) ([]report.Finding, error) {
	findings, err := detector.DetectSource(
		cmd.Context(),
		&sources.Git{
			Cmd:             gitCmd,
			Config:          &detector.Config,
			Remote:          sources.NewRemoteInfoContext(cmd.Context(), platform, source),
			Sema:            detector.Sema,
			MaxArchiveDepth: detector.MaxArchiveDepth,
		},
	)
	if err != nil {
		logging.Error().Err(err).Msg("failed to scan Git repository")
	}
	return findings, err
}

// scanStdin scans stdin. Errors are fatal because a report cannot be
// generated when scanning from a pipe...for now.
func scanStdin(cmd *cobra.Command, detector *detect.Detector) []report.Finding {
	findings, err := detector.DetectSource(
		cmd.Context(),
		&sources.File{
			Content:         os.Stdin,
			MaxArchiveDepth: detector.MaxArchiveDepth,
		},
	)
	if err != nil {
		logging.Fatal().Err(err).Msg("failed scan input from stdin")
	}
	return findings
}

// newGitLogCmd creates a git log command and resolves the SCM platform from
// the `--platform` flag.
func newGitLogCmd(cmd *cobra.Command, source string) (*sources.GitCmd, scm.Platform) {
	gitCmd, err := sources.NewGitLogCmdContext(cmd.Context(), source, mustGetStringFlag(cmd, "log-opts"))
	if err != nil {
		logging.Fatal().Err(err).Msg("could not create Git log cmd")
	}

	platform, err := scm.PlatformFromString(mustGetStringFlag(cmd, "platform"))
	if err != nil {
		logging.Fatal().Err(err).Send()
	}
	return gitCmd, platform
}

// newGitDiffCmd creates a git diff command. Remote info and links are
// irrelevant for uncommitted changes, hence scm.NoPlatform.
func newGitDiffCmd(cmd *cobra.Command, source string, staged bool) (*sources.GitCmd, scm.Platform) {
	gitCmd, err := sources.NewGitDiffCmdContext(cmd.Context(), source, staged)
	if err != nil {
		logging.Fatal().Err(err).Msg("could not create Git diff cmd")
	}
	return gitCmd, scm.NoPlatform
}
