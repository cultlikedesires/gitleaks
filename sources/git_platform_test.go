package sources

import (
	"net/url"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/cmd/scm"
)

func TestPlatformFromHost(t *testing.T) {
	tests := []struct {
		remote   string
		expected scm.Platform
	}{
		{remote: "https://github.com/gitleaks/gitleaks", expected: scm.GitHubPlatform},
		{remote: "https://GitHub.com/gitleaks/gitleaks", expected: scm.GitHubPlatform},
		{remote: "https://gitlab.com/gitleaks/gitleaks", expected: scm.GitLabPlatform},
		{remote: "https://dev.azure.com/org/project/_git/repo", expected: scm.AzureDevOpsPlatform},
		{remote: "https://visualstudio.com/org/_git/repo", expected: scm.AzureDevOpsPlatform},
		{remote: "https://gitea.com/gitea/tea", expected: scm.GiteaPlatform},
		{remote: "https://codeberg.org/forgejo/forgejo", expected: scm.GiteaPlatform},
		{remote: "https://code.forgejo.org/forgejo/forgejo", expected: scm.GiteaPlatform},
		{remote: "https://bitbucket.org/atlassian/stash", expected: scm.BitbucketPlatform},
		{remote: "https://git.example.com/gitleaks/gitleaks", expected: scm.UnknownPlatform},
		// Self-hosted instances aren't detected by host.
		{remote: "https://github.example.com/gitleaks/gitleaks", expected: scm.UnknownPlatform},
	}

	for _, tt := range tests {
		t.Run(tt.remote, func(t *testing.T) {
			u, err := url.Parse(tt.remote)
			require.NoError(t, err)

			assert.Equal(t, tt.expected, platformFromHost(u))
		})
	}
}

func TestSshUrlPattern(t *testing.T) {
	tests := []struct {
		remote   string
		expected []string
	}{
		{
			remote:   "git@github.com:gitleaks/gitleaks.git",
			expected: []string{"github.com", "gitleaks/gitleaks"},
		},
		{
			remote:   "git@github.com:gitleaks/gitleaks",
			expected: []string{"github.com", "gitleaks/gitleaks"},
		},
		{
			remote:   "git@git.example.com:7999/group/sub-group/repo.git",
			expected: []string{"git.example.com", "group/sub-group/repo"},
		},
		{
			remote:   "https://github.com/gitleaks/gitleaks.git",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.remote, func(t *testing.T) {
			matches := sshUrlpat.FindStringSubmatch(tt.remote)
			if tt.expected == nil {
				assert.Nil(t, matches)
				return
			}

			require.Len(t, matches, 3)
			assert.Equal(t, tt.expected, matches[1:])
		})
	}
}

func TestNewRemoteInfo_NoPlatform(t *testing.T) {
	// `scm.NoPlatform` explicitly disables link generation, so the remote is
	// never resolved.
	info := NewRemoteInfo(scm.NoPlatform, t.TempDir())

	assert.Equal(t, scm.NoPlatform, info.Platform)
	assert.Empty(t, info.Url)
}

func TestNewRemoteInfo_NoRemote(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("git", "init", dir)
	require.NoError(t, cmd.Run())

	// A repository without a remote can't have links, so the platform is
	// downgraded to `scm.NoPlatform`.
	info := NewRemoteInfo(scm.UnknownPlatform, dir)

	assert.Equal(t, scm.NoPlatform, info.Platform)
	assert.Empty(t, info.Url)
}
