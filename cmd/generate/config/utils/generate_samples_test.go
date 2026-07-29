package utils

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/zricethezav/gitleaks/v8/regexp"
)

func TestMergeRegexps(t *testing.T) {
	merged := MergeRegexps(
		regexp.MustCompile(`foo[0-9]`),
		regexp.MustCompile(`bar[0-9]`),
	)

	assert.Equal(t, `foo[0-9]|bar[0-9]`, merged.String())
	assert.True(t, merged.MatchString("foo1"))
	assert.True(t, merged.MatchString("bar2"))
	assert.False(t, merged.MatchString("baz3"))
}

func TestGenerateSampleSecret(t *testing.T) {
	assert.Equal(
		t,
		`example_api_token = "exmpl-abc12"`,
		GenerateSampleSecret("example", "exmpl-abc12"),
	)
}

func TestGenerateSampleSecrets(t *testing.T) {
	const secret = "exmpl-abc12"
	samples := GenerateSampleSecrets("example", secret)

	assert.NotEmpty(t, samples)
	for _, sample := range samples {
		assert.Contains(t, sample, secret)
	}
	// Both the identifier and its uppercase form are substituted.
	assert.Contains(t, samples, `exampleToken := "`+secret+`"`)
	assert.Contains(t, samples, `System.setProperty("EXAMPLE_TOKEN", "`+secret+`")`)
}

// TestGeneratedRegexDetectsSamples ensures the generated samples are detected
// by the generated semi-generic regex.
func TestGeneratedRegexDetectsSamples(t *testing.T) {
	const secret = "exmpl-Abc12Def34Ghi56Jkl78"
	re := GenerateSemiGenericRegex([]string{"example"}, `exmpl-[\w-]{20}`, true)

	for _, sample := range GenerateSampleSecrets("example", secret) {
		assert.True(
			t,
			re.MatchString(sample),
			"sample %q should be detected",
			strings.ReplaceAll(sample, "\n", `\n`),
		)
	}
}
