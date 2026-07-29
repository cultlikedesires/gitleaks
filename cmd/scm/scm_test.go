package scm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformString(t *testing.T) {
	tests := []struct {
		platform Platform
		expected string
	}{
		{UnknownPlatform, "unknown"},
		{NoPlatform, "none"},
		{GitHubPlatform, "github"},
		{GitLabPlatform, "gitlab"},
		{AzureDevOpsPlatform, "azuredevops"},
		{GiteaPlatform, "gitea"},
		{BitbucketPlatform, "bitbucket"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.platform.String())
		})
	}
}

func TestPlatformFromString(t *testing.T) {
	tests := []struct {
		input    string
		expected Platform
		wantErr  bool
	}{
		{input: "", expected: UnknownPlatform},
		{input: "unknown", expected: UnknownPlatform},
		{input: "none", expected: NoPlatform},
		{input: "github", expected: GitHubPlatform},
		{input: "GitHub", expected: GitHubPlatform},
		{input: "gitlab", expected: GitLabPlatform},
		{input: "azuredevops", expected: AzureDevOpsPlatform},
		{input: "AZUREDEVOPS", expected: AzureDevOpsPlatform},
		{input: "gitea", expected: GiteaPlatform},
		{input: "bitbucket", expected: BitbucketPlatform},
		{input: "sourceforge", expected: UnknownPlatform, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			actual, err := PlatformFromString(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.input)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.expected, actual)
		})
	}
}

func TestPlatformRoundTrip(t *testing.T) {
	for _, p := range []Platform{
		UnknownPlatform,
		NoPlatform,
		GitHubPlatform,
		GitLabPlatform,
		AzureDevOpsPlatform,
		GiteaPlatform,
		BitbucketPlatform,
	} {
		actual, err := PlatformFromString(p.String())
		require.NoError(t, err)
		assert.Equal(t, p, actual)
	}
}
