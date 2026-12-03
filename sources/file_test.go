package sources

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

// collect gathers every fragment yielded by the source.
func collect(t *testing.T, s Source) []Fragment {
	t.Helper()

	var fragments []Fragment
	require.NoError(t, s.Fragments(context.Background(), func(fragment Fragment, err error) error {
		require.NoError(t, err)
		fragments = append(fragments, fragment)
		return nil
	}))
	return fragments
}

func filePaths(fragments []Fragment) []string {
	paths := make([]string, 0, len(fragments))
	for _, f := range fragments {
		paths = append(paths, f.FilePath)
	}
	sort.Strings(paths)
	return paths
}

func TestFileFragments(t *testing.T) {
	const content = "package main\n\nfunc main() {}\n"
	path := filepath.Join(t.TempDir(), "main.go")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()

	fragments := collect(t, &File{Content: f, Path: path})

	require.Len(t, fragments, 1)
	assert.Equal(t, content, fragments[0].Raw)
	assert.Equal(t, []byte(content), fragments[0].Bytes)
	// The fragment path is always normalized to `/`.
	assert.Equal(t, filepath.ToSlash(path), fragments[0].FilePath)
	assert.Equal(t, 1, fragments[0].StartLine)
	assert.Empty(t, fragments[0].SymlinkFile)
}

func TestFileFragments_Chunks(t *testing.T) {
	// A small buffer splits the content into several fragments, each ending on
	// a safe (blank line) boundary.
	source := &File{
		Content: strings.NewReader("aaa\n\nbbb\n\nccc\n\n"),
		Path:    "chunked.txt",
		Buffer:  make([]byte, 5),
	}

	fragments := collect(t, source)

	require.Len(t, fragments, 3)
	assert.Equal(t, "aaa\n\n", fragments[0].Raw)
	assert.Equal(t, 1, fragments[0].StartLine)
	assert.Equal(t, "bbb\n\n", fragments[1].Raw)
	assert.Equal(t, 3, fragments[1].StartLine)
	assert.Equal(t, "ccc\n\n", fragments[2].Raw)
	assert.Equal(t, 5, fragments[2].StartLine)
}

func TestFileFragments_Symlink(t *testing.T) {
	source := &File{
		Content: strings.NewReader("secret = value\n"),
		Path:    "real.txt",
		Symlink: "link.txt",
	}

	fragments := collect(t, source)

	require.Len(t, fragments, 1)
	assert.Equal(t, "link.txt", fragments[0].SymlinkFile)
}

func TestFileFragments_SkipsBinary(t *testing.T) {
	// `%PDF` identifies an `application/pdf` file, which is skipped.
	source := &File{
		Content: strings.NewReader("%PDF-1.7\nAKIALALEMEL33243OLIA\n"),
		Path:    "not-really.pdf",
	}

	assert.Empty(t, collect(t, source))
}

func TestFileFragments_YieldError(t *testing.T) {
	expected := errors.New("boom")
	source := &File{
		Content: strings.NewReader("aaa\nbbb\nccc\nddd\n"),
		Path:    "chunked.txt",
		Buffer:  make([]byte, 8),
	}

	err := source.Fragments(context.Background(), func(Fragment, error) error {
		return expected
	})

	assert.ErrorIs(t, err, expected)
}

func TestFileFragments_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	source := &File{Content: strings.NewReader("nothing to see here\n"), Path: "main.go"}
	err := source.Fragments(ctx, func(Fragment, error) error {
		return nil
	})

	assert.ErrorIs(t, err, context.Canceled)
}

func TestFileFragments_Archives(t *testing.T) {
	tests := []struct {
		name            string
		path            string
		maxArchiveDepth int
		expectedPaths   []string
		// missingPaths are paths that must not be yielded
		missingPaths []string
	}{
		{
			name:          "archive support disabled",
			path:          "../testdata/archives/files.zip",
			expectedPaths: []string{},
		},
		{
			name:            "zip",
			path:            "../testdata/archives/files.zip",
			maxArchiveDepth: 1,
			expectedPaths: []string{
				"../testdata/archives/files.zip!files/.env.prod",
				"../testdata/archives/files.zip!files/.gitleaksignore",
				"../testdata/archives/files.zip!files/api.go",
				"../testdata/archives/files.zip!files/main.go",
			},
		},
		{
			name:            "tar",
			path:            "../testdata/archives/files.tar",
			maxArchiveDepth: 1,
			expectedPaths: []string{
				"../testdata/archives/files.tar!files/.env.prod",
				"../testdata/archives/files.tar!files/.gitleaksignore",
				"../testdata/archives/files.tar!files/api.go",
				"../testdata/archives/files.tar!files/main.go",
			},
		},
		{
			name:            "compressed file",
			path:            "../testdata/archives/files/main.go.gz",
			maxArchiveDepth: 1,
			expectedPaths:   []string{"../testdata/archives/files/main.go.gz"},
		},
		{
			name:            "nested archive exceeding depth",
			path:            "../testdata/archives/nested.tar.gz",
			maxArchiveDepth: 1,
			expectedPaths: []string{
				"../testdata/archives/nested.tar.gz!archives/files/.env.prod",
				"../testdata/archives/nested.tar.gz!archives/files/.gitleaksignore",
				"../testdata/archives/nested.tar.gz!archives/files/api.go",
				"../testdata/archives/nested.tar.gz!archives/files/main.go",
			},
			missingPaths: []string{
				"../testdata/archives/nested.tar.gz!archives/files.zip!files/main.go",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open(tt.path)
			require.NoError(t, err)
			defer f.Close()

			fragments := collect(t, &File{
				Content:         f,
				Path:            tt.path,
				MaxArchiveDepth: tt.maxArchiveDepth,
			})

			paths := filePaths(fragments)
			if len(tt.missingPaths) == 0 {
				assert.Equal(t, tt.expectedPaths, paths)
				return
			}
			assert.Subset(t, paths, tt.expectedPaths)
			for _, missing := range tt.missingPaths {
				assert.NotContains(t, paths, missing)
			}
		})
	}
}

func TestFileFragments_NestedArchive(t *testing.T) {
	const path = "../testdata/archives/nested.tar.gz"
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()

	paths := filePaths(collect(t, &File{Content: f, Path: path, MaxArchiveDepth: 2}))

	assert.Subset(t, paths, []string{
		"../testdata/archives/nested.tar.gz!archives/files/main.go",
		"../testdata/archives/nested.tar.gz!archives/files.zip!files/main.go",
		"../testdata/archives/nested.tar.gz!archives/files.tar!files/main.go",
		"../testdata/archives/nested.tar.gz!archives/files.7z!files/main.go",
	})
}

func TestFileFragments_ArchiveAllowlist(t *testing.T) {
	const path = "../testdata/archives/files.zip"
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()

	source := &File{
		Content:         f,
		Path:            path,
		MaxArchiveDepth: 1,
		Config: &config.Config{
			Allowlists: []*config.Allowlist{
				{Paths: []*regexp.Regexp{regexp.MustCompile(`\.env`)}},
			},
		},
	}

	assert.Equal(
		t,
		[]string{
			path + "!files/.gitleaksignore",
			path + "!files/api.go",
			path + "!files/main.go",
		},
		filePaths(collect(t, source)),
	)
}

func TestFileFullPath(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		outerPaths []string
		expected   string
	}{
		{
			name:     "no outer paths",
			path:     "foo/bar.go",
			expected: "foo/bar.go",
		},
		{
			name:       "single outer path",
			path:       "bar.go",
			outerPaths: []string{"foo.zip"},
			expected:   "foo.zip!bar.go",
		},
		{
			name:       "nested outer paths",
			path:       "bar.go",
			outerPaths: []string{"outer.tar.gz", "inner.tar"},
			expected:   "outer.tar.gz!inner.tar!bar.go",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &File{Path: tt.path, outerPaths: tt.outerPaths}
			assert.Equal(t, tt.expected, s.FullPath())
		})
	}
}
