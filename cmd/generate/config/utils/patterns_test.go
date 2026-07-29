package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/zricethezav/gitleaks/v8/regexp"
)

func TestPatterns(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		valid   []string
		invalid []string
	}{
		{
			name:    "numeric",
			pattern: Numeric("3"),
			valid:   []string{"123", "000"},
			invalid: []string{"12", "abc"},
		},
		{
			name:    "hex",
			pattern: Hex("4"),
			valid:   []string{"0f0f", "abcd"},
			invalid: []string{"0f0", "ghij", "ABCD"},
		},
		{
			name:    "alphanumeric",
			pattern: AlphaNumeric("5"),
			valid:   []string{"abc12", "00000"},
			invalid: []string{"abc1", "abc-1", "ABC12"},
		},
		{
			name:    "alphanumeric extended short",
			pattern: AlphaNumericExtendedShort("6"),
			valid:   []string{"abc-12", "ab_c12"},
			invalid: []string{"abc=12", "abc/12"},
		},
		{
			name:    "alphanumeric extended",
			pattern: AlphaNumericExtended("6"),
			valid:   []string{"abc=12", "abc-12", "ab_c12"},
			invalid: []string{"abc/12", "abc+12"},
		},
		{
			name:    "alphanumeric extended long",
			pattern: AlphaNumericExtendedLong("6"),
			valid:   []string{"abc/12", "abc+12", "abc=12"},
			invalid: []string{"abc.12", "abc!12"},
		},
		{
			name:    "uuid",
			pattern: Hex8_4_4_4_12(),
			valid:   []string{"cafebabe-dead-beef-1234-0123456789ab"},
			invalid: []string{"cafebabe-dead-beef-1234-0123456789a", "cafebabedeadbeef12340123456789ab"},
		},
		{
			name:    "size range",
			pattern: AlphaNumeric("2,4"),
			valid:   []string{"ab", "abcd"},
			invalid: []string{"a", "!!"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Anchor the pattern so that partial matches don't count.
			re := regexp.MustCompile(`^(?:` + tt.pattern + `)$`)
			for _, valid := range tt.valid {
				assert.True(t, re.MatchString(valid), "%q should match %q", tt.pattern, valid)
			}
			for _, invalid := range tt.invalid {
				assert.False(t, re.MatchString(invalid), "%q should not match %q", tt.pattern, invalid)
			}
		})
	}
}
