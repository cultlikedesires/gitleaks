package sources

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"testing"

	"github.com/fatih/semgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

// filesFixture creates a directory tree to scan:
//
//	<dir>/main.go
//	<dir>/empty.txt        (empty)
//	<dir>/large.txt        (~2kb)
//	<dir>/vendor/vendor.go
func filesFixture(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty.txt"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "large.txt"), bytes.Repeat([]byte("a\n"), 1_000), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "vendor"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vendor", "vendor.go"), []byte("package vendor\n"), 0o600))

	return dir
}

func allowlist(paths ...string) *config.Config {
	var regexes []*regexp.Regexp
	for _, path := range paths {
		regexes = append(regexes, regexp.MustCompile(path))
	}
	return &config.Config{
		Allowlists: []*config.Allowlist{{Paths: regexes}},
	}
}

// scanTargetPaths collects the paths of the scan targets, relative to dir.
func scanTargetPaths(t *testing.T, dir string, files *Files) []string {
	t.Helper()

	var paths []string
	require.NoError(t, files.scanTargets(context.Background(), func(target ScanTarget, err error) error {
		require.NoError(t, err)
		rel, err := filepath.Rel(dir, target.Path)
		require.NoError(t, err)
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	}))
	sort.Strings(paths)
	return paths
}

func TestFilesScanTargets(t *testing.T) {
	dir := filesFixture(t)

	tests := []struct {
		name     string
		files    Files
		expected []string
	}{
		{
			name:     "all files",
			files:    Files{},
			expected: []string{"large.txt", "main.go", "vendor/vendor.go"},
		},
		{
			name:     "max file size skips large files",
			files:    Files{MaxFileSize: 1_000},
			expected: []string{"main.go", "vendor/vendor.go"},
		},
		{
			name:     "allowlisted file is skipped",
			files:    Files{Config: allowlist(`large\.txt$`)},
			expected: []string{"main.go", "vendor/vendor.go"},
		},
		{
			name:     "allowlisted directory is skipped",
			files:    Files{Config: allowlist(`vendor$`)},
			expected: []string{"large.txt", "main.go"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := tt.files
			files.Path = dir

			assert.Equal(t, tt.expected, scanTargetPaths(t, dir, &files))
		})
	}
}

func TestFilesScanTargets_Symlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks behave differently on windows")
	}

	dir := filesFixture(t)
	require.NoError(t, os.Symlink(filepath.Join(dir, "main.go"), filepath.Join(dir, "link.go")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "vendor"), filepath.Join(dir, "link-dir")))

	t.Run("symlinks are ignored by default", func(t *testing.T) {
		files := &Files{Path: dir}
		assert.Equal(
			t,
			[]string{"large.txt", "main.go", "vendor/vendor.go"},
			scanTargetPaths(t, dir, files),
		)
	})

	t.Run("symlinks resolve to their target", func(t *testing.T) {
		files := &Files{Path: dir, FollowSymlinks: true}
		// `link.go` resolves to `main.go`, and the symlink to a directory is skipped.
		assert.Equal(
			t,
			[]string{"large.txt", "main.go", "main.go", "vendor/vendor.go"},
			scanTargetPaths(t, dir, files),
		)
	})
}

func TestFilesFragments(t *testing.T) {
	dir := filesFixture(t)
	files := &Files{
		Path: dir,
		Sema: semgroup.NewGroup(context.Background(), 4),
	}

	// Fragments are yielded from multiple goroutines.
	var (
		mu    sync.Mutex
		paths []string
	)
	require.NoError(t, files.Fragments(context.Background(), func(fragment Fragment, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, fragment.FilePath)
		if err != nil {
			return err
		}

		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	}))
	sort.Strings(paths)

	assert.Equal(t, []string{"large.txt", "main.go", "vendor/vendor.go"}, paths)
}

func TestFilesFragments_ContextCancelled(t *testing.T) {
	dir := filesFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	files := &Files{Path: dir, Sema: semgroup.NewGroup(ctx, 4)}
	err := files.Fragments(ctx, func(Fragment, error) error {
		return nil
	})

	assert.ErrorIs(t, err, context.Canceled)
}

func TestDirectoryTargets(t *testing.T) {
	dir := filesFixture(t)
	s := semgroup.NewGroup(context.Background(), 4)

	targets, err := DirectoryTargets(dir, s, false, []*config.Allowlist{
		{Paths: []*regexp.Regexp{regexp.MustCompile(`vendor`)}},
	})
	require.NoError(t, err)

	var paths []string
	for target := range targets {
		rel, err := filepath.Rel(dir, target.Path)
		require.NoError(t, err)
		paths = append(paths, filepath.ToSlash(rel))
	}
	require.NoError(t, s.Wait())
	sort.Strings(paths)

	assert.Equal(t, []string{"large.txt", "main.go"}, paths)
}
