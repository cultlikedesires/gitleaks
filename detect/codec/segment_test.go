package codec

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// base64 of `longer-encoded-secret-test`
	encodedSecret = `bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q=`
	decodedSecret = `longer-encoded-secret-test`
)

func TestTags(t *testing.T) {
	t.Run("no segments", func(t *testing.T) {
		assert.Equal(t, []string{}, Tags(nil))
	})

	t.Run("single encoding", func(t *testing.T) {
		_, segments := NewDecoder().Decode("token: "+encodedSecret, nil)
		require.NotEmpty(t, segments)

		assert.Equal(t, []string{"decoded:base64", "decode-depth:1"}, Tags(segments))
	})

	t.Run("nested encodings", func(t *testing.T) {
		decoder := NewDecoder()
		// `bG9uZ2VyLWVuY29kZWQtc2VjcmV0LXRlc3Q=` base64 encoded a second time.
		data, segments := decoder.Decode(
			"token: Ykc5dVoyVnlMV1Z1WTI5a1pXUXRjMlZqY21WMExYUmxjM1E9",
			nil,
		)
		require.NotEmpty(t, segments)
		assert.Equal(t, []string{"decoded:base64", "decode-depth:1"}, Tags(segments))

		_, segments = decoder.Decode(data, segments)
		require.NotEmpty(t, segments)
		assert.Equal(t, []string{"decoded:base64", "decode-depth:2"}, Tags(segments))
	})
}

func TestCurrentLine(t *testing.T) {
	t.Run("no segments returns everything", func(t *testing.T) {
		assert.Equal(t, "a\nb\nc", CurrentLine(nil, "a\nb\nc"))
	})

	t.Run("returns the line containing the segment", func(t *testing.T) {
		raw := "first line\ntoken: " + encodedSecret + "\nlast line\n"
		decoded, segments := NewDecoder().Decode(raw, nil)
		require.NotEmpty(t, segments)

		assert.Equal(t, "\ntoken: "+decodedSecret, CurrentLine(segments, decoded))
	})
}

func TestAdjustMatchIndex(t *testing.T) {
	t.Run("no segments returns the index unchanged", func(t *testing.T) {
		assert.Equal(t, []int{3, 7}, AdjustMatchIndex(nil, []int{3, 7}))
	})

	t.Run("maps the match back to the encoded value", func(t *testing.T) {
		raw := "token: " + encodedSecret
		decoded, segments := NewDecoder().Decode(raw, nil)
		require.NotEmpty(t, segments)

		start := strings.Index(decoded, decodedSecret)
		require.NotEqual(t, -1, start)

		adjusted := AdjustMatchIndex(segments, []int{start, start + len(decodedSecret)})

		assert.Equal(t, encodedSecret, raw[adjusted[0]:adjusted[1]])
	})
}

func TestSegmentsWithDecodedOverlap(t *testing.T) {
	decoded, segments := NewDecoder().Decode("token: "+encodedSecret, nil)
	require.Len(t, segments, 1)

	start := strings.Index(decoded, decodedSecret)
	require.NotEqual(t, -1, start)

	assert.Equal(
		t,
		segments,
		SegmentsWithDecodedOverlap(segments, start, start+len(decodedSecret)),
	)
	assert.Empty(t, SegmentsWithDecodedOverlap(segments, 0, 1))
	assert.Empty(t, SegmentsWithDecodedOverlap(nil, start, start+1))
}
