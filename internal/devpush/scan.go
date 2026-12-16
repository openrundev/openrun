// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package devpush

import (
	"archive/tar"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/openrundev/openrun/internal/types"
)

// IgnoreFile is the optional file in the source root with upload
// exclusions in gitignore syntax. It has the last word: a !pattern line
// includes a path which .gitignore or the built in list excludes
const IgnoreFile = ".openrunignore"

const gitIgnoreFile = ".gitignore"

// defaultIgnores are never part of an app's source. Build output dirs like
// dist and target are deliberately not listed: an app can serve files from
// them (static/dist/lib.js)
var defaultIgnores = []string{
	".git/",
	"node_modules/",
	".venv/",
	"__pycache__/",
	"*.pyc",
	"*.pyo",
	".DS_Store",
	"*.swp",
	"*.swo",
	"*~",
	tmpPrefix + "*",
}

// Skipped is a path left out of the manifest
type Skipped struct {
	Name   string
	Reason string
}

// ScanResult is the manifest of a local source dir
type ScanResult struct {
	Files   []types.PushFile
	Skipped []Skipped
}

// ScanDir builds the push manifest of the source dir: every regular file
// not excluded by the built in list, the .gitignore files or .openrunignore
func ScanDir(dir string) (*ScanResult, error) {
	// A source dir given as a symlink is scanned at its target: WalkDir
	// does not descend into a symlinked root and would report an empty
	// source, which a push takes for every file having been deleted
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	// Later patterns win: built in list, then the .gitignore files, then
	// .openrunignore. A directory's .gitignore is read when the walk enters
	// it, so nothing is read inside an excluded directory
	var patterns []gitignore.Pattern
	for _, line := range defaultIgnores {
		patterns = append(patterns, gitignore.ParsePattern(line, nil))
	}
	own, err := readIgnoreFile(filepath.Join(dir, IgnoreFile), nil)
	if err != nil {
		return nil, err
	}
	var matcher gitignore.Matcher
	enterDir := func(fullPath string, domain []string) error {
		found, err := readIgnoreFile(filepath.Join(fullPath, gitIgnoreFile), domain)
		if err != nil {
			return err
		}
		if matcher == nil || len(found) > 0 {
			patterns = append(patterns, found...)
			matcher = gitignore.NewMatcher(append(slices.Clone(patterns), own...))
		}
		return nil
	}
	if err := enterDir(dir, nil); err != nil {
		return nil, err
	}

	result := &ScanResult{}
	err = filepath.WalkDir(dir, func(fullPath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if fullPath == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, fullPath)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		parts := strings.Split(name, "/")
		if matcher.Match(parts, entry.IsDir()) {
			result.Skipped = append(result.Skipped, Skipped{Name: name, Reason: "ignored"})
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return enterDir(fullPath, parts)
		}
		if !entry.Type().IsRegular() {
			result.Skipped = append(result.Skipped, Skipped{Name: name, Reason: "not a regular file"})
			return nil
		}
		if err := ValidName(name); err != nil {
			result.Skipped = append(result.Skipped, Skipped{Name: name, Reason: err.Error()})
			return nil
		}
		fileInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if fileInfo.Size() > MaxFileBytes {
			return fmt.Errorf("%s is %d bytes, over the push limit of %d: exclude it in %s", name, fileInfo.Size(), int64(MaxFileBytes), IgnoreFile)
		}
		sha, err := HashFile(fullPath)
		if err != nil {
			return err
		}
		result.Files = append(result.Files, types.PushFile{
			Name: name, Sha256: sha, Size: fileInfo.Size(), Mode: uint32(fileInfo.Mode().Perm()),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(result.Files) > MaxManifestFiles {
		return nil, fmt.Errorf("source has %d files, over the push limit of %d: exclude files in %s", len(result.Files), MaxManifestFiles, IgnoreFile)
	}
	sort.Slice(result.Files, func(i, j int) bool { return result.Files[i].Name < result.Files[j].Name })
	return result, nil
}

// readIgnoreFile reads the patterns of a gitignore syntax file, none when
// there is no such file. domain is the path of the file's directory, which
// its patterns are relative to
func readIgnoreFile(name string, domain []string) ([]gitignore.Pattern, error) {
	file, err := os.Open(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close() //nolint:errcheck
	var patterns []gitignore.Pattern
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), " \t\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, gitignore.ParsePattern(line, domain))
	}
	return patterns, scanner.Err()
}

// HashFile returns the hex sha256 of a file's content
func HashFile(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close() //nolint:errcheck
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// LocalDir is a client side source dir opened for the changes the push makes
// to it (writing and removing the server generated files). Every path is
// resolved inside the dir: a symlink in the checkout cannot lead a write or
// a delete outside it
type LocalDir struct {
	root *os.Root
}

// OpenLocalDir opens the source dir for rooted access
func OpenLocalDir(dir string) (*LocalDir, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &LocalDir{root: root}, nil
}

func (l *LocalDir) Close() error { return l.root.Close() }

// Hash returns the hex sha256 of the regular file name, false when there is
// no such regular file inside the dir
func (l *LocalDir) Hash(name string) (string, bool) {
	osName := filepath.FromSlash(name)
	info, err := l.root.Lstat(osName)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	file, err := l.root.Open(osName)
	if err != nil {
		return "", false
	}
	defer file.Close() //nolint:errcheck
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", false
	}
	return hex.EncodeToString(hasher.Sum(nil)), true
}

// Write replaces the file name with content. It refuses a name which is
// not a plain file path inside the dir: an existing symlink at the name or
// a parent which leads outside
func (l *LocalDir) Write(name string, content []byte) error {
	if err := ValidName(name); err != nil {
		return err
	}
	osName := filepath.FromSlash(name)
	if info, err := l.root.Lstat(osName); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file in the source directory", name)
	}
	if dir := filepath.Dir(osName); dir != "." {
		if err := l.root.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	file, err := l.root.OpenFile(osName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(content)
	return errors.Join(writeErr, file.Close())
}

// SetExecutable makes the file name, written by Write, executable
func (l *LocalDir) SetExecutable(name string) error {
	return l.root.Chmod(filepath.FromSlash(name), 0755)
}

// Remove deletes the regular file name inside the dir
func (l *LocalDir) Remove(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	osName := filepath.FromSlash(name)
	info, err := l.root.Lstat(osName)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file in the source directory", name)
	}
	return l.root.Remove(osName)
}

// HashBytes returns the hex sha256 of data
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ErrSourceChanged is returned by WriteTar for a file which is gone, or
// shorter than its manifest entry: the source changed since it was scanned
var ErrSourceChanged = errors.New("the source changed during the push")

// WriteTar writes the named files of the source dir as a tar stream. A file
// which changed since the manifest was built either fails the server's hash
// check (same size or longer) or fails here with ErrSourceChanged (shorter,
// or gone); the push is retried from a new scan in both cases
func WriteTar(w io.Writer, dir string, files []types.PushFile) error {
	tarWriter := tar.NewWriter(w)
	for _, file := range files {
		if err := writeTarFile(tarWriter, dir, file); err != nil {
			return err
		}
	}
	return tarWriter.Close()
}

func writeTarFile(tarWriter *tar.Writer, dir string, file types.PushFile) error {
	in, err := os.Open(filepath.Join(dir, filepath.FromSlash(file.Name)))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s is gone", ErrSourceChanged, file.Name)
		}
		return err
	}
	defer in.Close() //nolint:errcheck
	header := &tar.Header{Name: file.Name, Mode: int64(file.Mode), Size: file.Size, Typeflag: tar.TypeReg}
	if err := tarWriter.WriteHeader(header); err != nil {
		return err
	}
	if _, err := io.CopyN(tarWriter, in, file.Size); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %s is shorter than when it was scanned", ErrSourceChanged, file.Name)
		}
		return fmt.Errorf("error reading %s: %w", file.Name, err)
	}
	return nil
}
