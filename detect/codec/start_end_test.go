package codec

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStartEndArithmetic(t *testing.T) {
	a := startEnd{5, 10}
	b := startEnd{2, 3}

	assert.Equal(t, startEnd{3, 7}, a.sub(b))
	assert.Equal(t, startEnd{7, 13}, a.add(b))
	assert.Equal(t, "[5,10]", a.String())
}

func TestStartEndOverlaps(t *testing.T) {
	tests := []struct {
		name     string
		a, b     startEnd
		expected bool
	}{
		{name: "identical", a: startEnd{0, 5}, b: startEnd{0, 5}, expected: true},
		{name: "partial", a: startEnd{0, 5}, b: startEnd{3, 8}, expected: true},
		{name: "touching", a: startEnd{0, 5}, b: startEnd{5, 8}, expected: true},
		{name: "contained", a: startEnd{0, 10}, b: startEnd{3, 4}, expected: true},
		{name: "disjoint", a: startEnd{0, 5}, b: startEnd{6, 8}, expected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.a.overlaps(tt.b))
			// overlaps is symmetric
			assert.Equal(t, tt.expected, tt.b.overlaps(tt.a))
		})
	}
}

func TestStartEndContains(t *testing.T) {
	outer := startEnd{0, 10}

	assert.True(t, outer.contains(startEnd{0, 10}))
	assert.True(t, outer.contains(startEnd{2, 8}))
	assert.False(t, outer.contains(startEnd{2, 11}))
	assert.False(t, outer.contains(startEnd{11, 12}))
}

func TestStartEndMergeAndOverflow(t *testing.T) {
	a := startEnd{5, 10}

	assert.Equal(t, startEnd{2, 10}, a.merge(startEnd{2, 7}))
	assert.Equal(t, startEnd{5, 15}, a.merge(startEnd{7, 15}))

	// The other extends 3 before the start and 5 past the end.
	assert.Equal(t, startEnd{-3, 5}, a.overflow(startEnd{2, 15}))
	// Fully contained, so there's no overflow.
	assert.Equal(t, startEnd{0, 0}, a.overflow(startEnd{6, 9}))
}

func TestEncodingKindString(t *testing.T) {
	assert.Equal(t, "percent", percentKind.String())
	assert.Equal(t, "unicode", unicodeKind.String())
	assert.Equal(t, "hex", hexKind.String())
	assert.Equal(t, "base64", base64Kind.String())
	// Out of range kinds have no name.
	assert.Equal(t, "", encodingKind(16).String())
}

func TestEncodingKindKinds(t *testing.T) {
	assert.Equal(t, []encodingKind{}, encodingKind(0).kinds())
	assert.Equal(t, []encodingKind{base64Kind}, base64Kind.kinds())
	assert.Equal(
		t,
		[]encodingKind{percentKind, hexKind, base64Kind},
		(percentKind | hexKind | base64Kind).kinds(),
	)
}
