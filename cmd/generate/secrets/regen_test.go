package secrets

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/regexp"
)

func TestNewSecret(t *testing.T) {
	patterns := []string{
		`[0-9]{10}`,
		`[a-f0-9]{32}`,
		`tok-[a-zA-Z0-9\-]{20}`,
		`AKIA[0-9A-Z]{16}`,
	}

	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			re := regexp.MustCompile(`^(?:` + pattern + `)$`)
			secret := NewSecret(pattern)

			assert.True(t, re.MatchString(secret), "%q should match %q", pattern, secret)
		})
	}
}

func TestNewSecret_InvalidRegexPanics(t *testing.T) {
	require.Panics(t, func() {
		NewSecret(`[a-z`)
	})
}
