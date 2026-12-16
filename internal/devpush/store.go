// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

// Package devpush implements the source push of managed dev apps: a client
// sends the manifest (path to content hash) of its local source dir, uploads
// the files the server lacks, and the server makes its copy match. The
// server side (Store) owns the app's source dir and a durable state file
// next to it; the client side (ScanDir) builds the manifest.
package devpush

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openrundev/openrun/internal/types"
)

const (
	MaxFileBytes     = 64 << 20  // cap on one pushed file
	MaxPushBytes     = 512 << 20 // cap on the files of one push
	MaxManifestFiles = 20000     // cap on the entries of one manifest

	stateSuffix = ".push.json"
	stageSuffix = ".push.tmp"
	tmpPrefix   = ".openrun-push-"
)

// ErrMissing is returned by Commit when the upload does not hold every file
// the server lacks: the client has to plan again
type ErrMissing struct{ Names []string }

func (e *ErrMissing) Error() string {
	return fmt.Sprintf("push is missing the content of %d file(s) (%s): plan again and retry", len(e.Names), summarize(e.Names))
}

// ErrConflict is returned by Commit when a pushed path is blocked by content
// which no push uploaded (server generated files, container output)
type ErrConflict struct{ Paths []string }

func (e *ErrConflict) Error() string {
	return fmt.Sprintf("push is blocked by content on the server which push did not upload: %s", summarize(e.Paths))
}

// ErrBusy is returned by Commit while another commit to the same app runs
var ErrBusy = errors.New("another push to this app is in progress")

// ErrContentMismatch is returned by Commit when an uploaded file is not what
// its manifest entry says: the file changed on the client between the scan
// and the upload. The push is retried with a new scan
var ErrContentMismatch = errors.New("uploaded content does not match its manifest entry")

func summarize(names []string) string {
	const limit = 8
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

// State is the durable push state of one managed dev app, stored next to
// its source dir so that the two are kept or lost together
type State struct {
	// Generation counts the commits; zero means nothing was pushed
	Generation int `json:"generation"`
	// Files is the manifest of the last commit (name to sha256): the only
	// files a later push may delete
	Files map[string]string `json:"files"`
	// Generated are the names of the files the server itself wrote into the
	// source dir. Tombstones are generated files which were removed again,
	// with the hash of their last content
	Generated  map[string]bool    `json:"generated"`
	Tombstones map[string]string  `json:"tombstones"`
	LastPush   *types.DevPushInfo `json:"last_push,omitempty"`
}

// Store is the server side of the push for one app
type Store struct {
	dir       string // the app's source dir
	statePath string
	stageDir  string

	commitMu sync.Mutex // one commit at a time
	mu       sync.Mutex // guards state and hashCache
	state    *State
	// stateStamp is the state file as this process last read or wrote it.
	// A file which differs was written by another server node sharing the
	// source dir: the state is then read again
	stateStamp fileStamp
	// hashCache avoids hashing unchanged files on every plan
	hashCache map[string]hashEntry
}

type fileStamp struct {
	size    int64
	modTime time.Time
}

func (s *Store) stateFileStamp() (fileStamp, bool) {
	info, err := os.Stat(s.statePath)
	if err != nil {
		return fileStamp{}, false
	}
	return fileStamp{size: info.Size(), modTime: info.ModTime()}, true
}

type hashEntry struct {
	size    int64
	modTime time.Time
	sha     string
}

// StatePath returns the state file path of the source dir
func StatePath(dir string) string {
	return filepath.Clean(dir) + stateSuffix
}

// NewStore opens the push store over the source dir
func NewStore(dir string) *Store {
	dir = filepath.Clean(dir)
	return &Store{dir: dir, statePath: StatePath(dir), stageDir: dir + stageSuffix, hashCache: map[string]hashEntry{}}
}

// Remove deletes the source dir with its state and staging area
func Remove(dir string) error {
	dir = filepath.Clean(dir)
	return errors.Join(os.RemoveAll(dir), os.RemoveAll(dir+stageSuffix),
		removeIfExists(StatePath(dir)), removeIfExists(StatePath(dir)+stateTmpSuffix))
}

func removeIfExists(name string) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// load reads the state file once. A missing file over a source dir which
// holds files means the state was lost: the app counts as pushed, with no
// manifest (the next commit deletes nothing). Caller holds s.mu
func (s *Store) load() (*State, error) {
	stamp, onDisk := s.stateFileStamp()
	if s.state != nil && (!onDisk || stamp == s.stateStamp) {
		return s.state, nil
	}
	state := &State{}
	data, err := os.ReadFile(s.statePath)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, state); err != nil {
			return nil, fmt.Errorf("error reading push state %s: %w", s.statePath, err)
		}
	case errors.Is(err, fs.ErrNotExist):
		entries, dirErr := os.ReadDir(s.dir)
		if dirErr == nil && len(entries) > 0 {
			state.Generation = 1
		}
	default:
		return nil, err
	}
	if state.Files == nil {
		state.Files = map[string]string{}
	}
	if state.Generated == nil {
		state.Generated = map[string]bool{}
	}
	if state.Tombstones == nil {
		state.Tombstones = map[string]string{}
	}
	// The stamp is taken with the state: a read which failed is tried again
	s.state, s.stateStamp = state, stamp
	return state, nil
}

// stateTmpSuffix is added to the state file's name while it is written
const stateTmpSuffix = ".tmp"

// save writes the state file atomically. Caller holds s.mu
func (s *Store) save() error {
	data, err := json.Marshal(s.state, jsontext.WithIndent(" "), json.Deterministic(true))
	if err != nil {
		return err
	}
	tmp := s.statePath + stateTmpSuffix
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.statePath); err != nil {
		return err
	}
	s.stateStamp, _ = s.stateFileStamp()
	return nil
}

// Generation returns the number of commits made to the app
func (s *Store) Generation() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return 0, err
	}
	return state.Generation, nil
}

// LastPush returns the info of the last commit, nil when there was none
func (s *Store) LastPush() *types.DevPushInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil || state.LastPush == nil {
		return nil
	}
	info := *state.LastPush
	return &info
}

// RecordGenerated notes that the server wrote name into the source dir
func (s *Store) RecordGenerated(name string) {
	name = path.Clean(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return
	}
	_, tombstoned := state.Tombstones[name]
	if state.Generated[name] && !tombstoned {
		return
	}
	state.Generated[name] = true
	delete(state.Tombstones, name)
	delete(state.Files, name) // an output is not a pushed file
	_ = s.save()
}

// RecordRemoved notes that the server removed its generated file name,
// whose last content hashed to sha (empty when it could not be read)
func (s *Store) RecordRemoved(name, sha string) {
	name = path.Clean(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return
	}
	// The name need not be in the inventory: an output which came with the
	// checkout (a generated file committed to git) was pushed as a plain
	// file, and the generator, finding it identical, never wrote it. Its
	// removal is tombstoned all the same, or the client would keep the copy
	// and push it back
	_, pushed := state.Files[name]
	if !state.Generated[name] && !pushed && sha == "" {
		return
	}
	delete(state.Generated, name)
	delete(state.Files, name)
	if sha != "" {
		state.Tombstones[name] = sha
	}
	_ = s.save()
}

// GeneratedFiles lists the generated files present on disk with their
// current hashes, and the tombstones of the removed ones
func (s *Store) GeneratedFiles() (generated, removed []types.PushGenerated, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return nil, nil, err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close() //nolint:errcheck

	generated, removed = []types.PushGenerated{}, []types.PushGenerated{}
	for name := range state.Generated {
		sha, size, ok := s.diskHash(root, name)
		if ok {
			generated = append(generated, types.PushGenerated{Name: name, Sha256: sha, Size: size})
		}
	}
	for name, sha := range state.Tombstones {
		removed = append(removed, types.PushGenerated{Name: name, Sha256: sha})
	}
	sort.Slice(generated, func(i, j int) bool { return generated[i].Name < generated[j].Name })
	sort.Slice(removed, func(i, j int) bool { return removed[i].Name < removed[j].Name })
	return generated, removed, nil
}

// Export copies the source of the app into destDir, which must be empty:
// the files the last push uploaded and the files the server generated. What
// else is in the source dir (container output, build files) is left out.
// It returns the number of files copied
func (s *Store) Export(destDir string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return 0, err
	}
	names := make([]string, 0, len(state.Files)+len(state.Generated))
	for name := range state.Files {
		names = append(names, name)
	}
	for name := range state.Generated {
		if _, pushed := state.Files[name]; !pushed {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return 0, err
	}
	defer root.Close() //nolint:errcheck
	copied := 0
	for _, name := range names {
		if ValidName(name) != nil {
			continue
		}
		osName := filepath.FromSlash(name)
		info, err := root.Lstat(osName)
		if err != nil || !info.Mode().IsRegular() {
			continue // gone since the push, or not a file any more
		}
		if err := exportFile(root, osName, filepath.Join(destDir, osName), info.Mode().Perm()); err != nil {
			return 0, fmt.Errorf("error copying %s: %w", name, err)
		}
		copied++
	}
	return copied, nil
}

func exportFile(root *os.Root, name, dest string, perm os.FileMode) error {
	src, err := root.Open(name)
	if err != nil {
		return err
	}
	defer src.Close() //nolint:errcheck
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm|0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close() //nolint:errcheck
		return err
	}
	return out.Close()
}

// ReadGenerated returns the content of a generated file. Only names in the
// generated inventory are served
func (s *Store) ReadGenerated(name string) ([]byte, error) {
	name = path.Clean(name)
	s.mu.Lock()
	state, err := s.load()
	known := err == nil && state.Generated[name]
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !known || ValidName(name) != nil {
		return nil, fmt.Errorf("%q is not a server generated file of this app", name)
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck
	return io.ReadAll(io.LimitReader(file, MaxFileBytes))
}

// diskHash hashes the regular file name under root, through the cache.
// Caller holds s.mu
func (s *Store) diskHash(root *os.Root, name string) (sha string, size int64, ok bool) {
	osName := filepath.FromSlash(name)
	info, err := root.Lstat(osName)
	if err != nil || !info.Mode().IsRegular() {
		delete(s.hashCache, name)
		return "", 0, false
	}
	if cached, found := s.hashCache[name]; found && cached.size == info.Size() && cached.modTime.Equal(info.ModTime()) {
		return cached.sha, cached.size, true
	}
	file, err := root.Open(osName)
	if err != nil {
		return "", 0, false
	}
	defer file.Close() //nolint:errcheck
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", 0, false
	}
	sha = hex.EncodeToString(hasher.Sum(nil))
	s.hashCache[name] = hashEntry{size: info.Size(), modTime: info.ModTime(), sha: sha}
	return sha, info.Size(), true
}

// ValidName checks a manifest file name: slash separated, relative, clean,
// with no parent references
func ValidName(name string) error {
	switch {
	case name == "" || name == ".":
		return fmt.Errorf("empty file name")
	case strings.ContainsAny(name, "\\\x00"):
		return fmt.Errorf("invalid file name %q", name)
	case path.IsAbs(name) || path.Clean(name) != name:
		return fmt.Errorf("invalid file name %q: must be a clean relative path", name)
	case name == ".." || strings.HasPrefix(name, "../"):
		return fmt.Errorf("invalid file name %q: outside the source dir", name)
	case filepath.VolumeName(filepath.FromSlash(name)) != "":
		return fmt.Errorf("invalid file name %q", name)
	case strings.HasPrefix(path.Base(name), tmpPrefix):
		return fmt.Errorf("invalid file name %q: reserved prefix", name)
	}
	return nil
}

// validateManifest checks the names, sizes and hashes of a manifest and that
// no file name is a directory of another
func validateManifest(files []types.PushFile) error {
	if len(files) > MaxManifestFiles {
		return fmt.Errorf("manifest has %d files, the limit is %d", len(files), MaxManifestFiles)
	}
	names := make(map[string]bool, len(files))
	var total int64
	for _, file := range files {
		if err := ValidName(file.Name); err != nil {
			return err
		}
		if names[file.Name] {
			return fmt.Errorf("duplicate file name %q", file.Name)
		}
		names[file.Name] = true
		if len(file.Sha256) != sha256.Size*2 {
			return fmt.Errorf("invalid sha256 for %q", file.Name)
		}
		// Lower case hex only, the form the hashes are compared in
		if _, err := hex.DecodeString(file.Sha256); err != nil || file.Sha256 != strings.ToLower(file.Sha256) {
			return fmt.Errorf("invalid sha256 for %q", file.Name)
		}
		if file.Size < 0 || file.Size > MaxFileBytes {
			return fmt.Errorf("file %q is %d bytes, the limit is %d", file.Name, file.Size, int64(MaxFileBytes))
		}
		total += file.Size
	}
	if total > MaxPushBytes {
		return fmt.Errorf("source is %d bytes, the limit is %d", total, int64(MaxPushBytes))
	}
	for name := range names {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			if names[dir] {
				return fmt.Errorf("%q is both a file and a directory of %q", dir, name)
			}
		}
	}
	return nil
}

// diff is what a commit of a manifest does to the source dir
type diff struct {
	write     []types.PushFile // files whose content has to be installed
	remove    []string         // files to remove, blockers included
	removeDir []string         // directories replaced by a file, emptied by remove
	conflicts []string
	skipped   map[string]bool // manifest names which are server outputs
}

// computeDiff compares the manifest with the source dir and the stored
// manifest. Caller holds s.mu
func (s *Store) computeDiff(root *os.Root, state *State, manifest *types.PushManifest) *diff {
	d := &diff{skipped: map[string]bool{}}
	wanted := make(map[string]bool, len(manifest.Files))
	for _, file := range manifest.Files {
		if state.Generated[file.Name] || state.Tombstones[file.Name] == file.Sha256 {
			// A server output (or the unmodified copy of a removed one) is
			// never taken from the client
			d.skipped[file.Name] = true
			continue
		}
		wanted[file.Name] = true
	}

	removing := map[string]bool{}
	conflicts := map[string]bool{}
	for _, file := range manifest.Files {
		if d.skipped[file.Name] {
			continue
		}
		// A file where the new file needs a directory
		for dir := path.Dir(file.Name); dir != "."; dir = path.Dir(dir) {
			info, err := root.Lstat(filepath.FromSlash(dir))
			if err != nil || info.IsDir() {
				continue
			}
			if _, tracked := state.Files[dir]; tracked {
				removing[dir] = true
			} else {
				conflicts[dir] = true
			}
		}
		info, err := root.Lstat(filepath.FromSlash(file.Name))
		switch {
		case err != nil:
			d.write = append(d.write, file)
		case info.IsDir():
			// A directory where the new file goes: every file below it has
			// to be one which push uploaded
			below, clean := s.trackedBelow(root, state, file.Name)
			if !clean {
				conflicts[file.Name] = true
				continue
			}
			for _, name := range below {
				removing[name] = true
			}
			d.removeDir = append(d.removeDir, file.Name)
			d.write = append(d.write, file)
		case !info.Mode().IsRegular():
			conflicts[file.Name] = true
		default:
			// Same content with other permission bits (a script made
			// executable) is a change too
			if sha, _, ok := s.diskHash(root, file.Name); !ok || sha != file.Sha256 || info.Mode().Perm() != installMode(file) {
				d.write = append(d.write, file)
			}
		}
	}

	if !manifest.NoDelete {
		for name := range state.Files {
			if !wanted[name] && !state.Generated[name] {
				removing[name] = true
			}
		}
	}
	for name := range removing {
		d.remove = append(d.remove, name)
	}
	for name := range conflicts {
		d.conflicts = append(d.conflicts, name)
	}
	sort.Strings(d.remove)
	sort.Strings(d.conflicts)
	return d
}

// trackedBelow lists the files under the directory dir. clean is false when
// any of them is not a file which push uploaded
func (s *Store) trackedBelow(root *os.Root, state *State, dir string) (names []string, clean bool) {
	clean = true
	err := fs.WalkDir(root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if _, tracked := state.Files[name]; !tracked {
			clean = false
			return fs.SkipAll
		}
		names = append(names, name)
		return nil
	})
	if err != nil {
		clean = false
	}
	return names, clean
}

// Plan reports what a commit of the manifest would do. Nothing is changed
func (s *Store) Plan(manifest *types.PushManifest) (*types.PushPlanResponse, error) {
	if err := validateManifest(manifest.Files); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck

	d := s.computeDiff(root, state, manifest)
	plan := &types.PushPlanResponse{Generation: state.Generation, Missing: []string{}, Delete: d.remove, Conflicts: d.conflicts}
	if plan.Delete == nil {
		plan.Delete = []string{}
	}
	if plan.Conflicts == nil {
		plan.Conflicts = []string{}
	}
	for _, file := range d.write {
		plan.Missing = append(plan.Missing, file.Name)
	}
	sort.Strings(plan.Missing)
	return plan, nil
}

// CommitResult is the outcome of a commit
type CommitResult struct {
	Generation int
	Changed    int
	Deleted    int
}

// Commit makes the source dir match the manifest, taking the content of the
// files the dir lacks from upload (a tar stream, optionally gzip compressed).
// Nothing is changed unless the upload is complete and no path is blocked.
// touch is called with each path (file or directory) about to be created,
// replaced or removed, so the caller can tell these changes from user edits
func (s *Store) Commit(manifest *types.PushManifest, upload io.Reader, user string, touch func(name string)) (*CommitResult, error) {
	if err := validateManifest(manifest.Files); err != nil {
		return nil, err
	}
	if !s.commitMu.TryLock() {
		return nil, ErrBusy
	}
	defer s.commitMu.Unlock()
	if touch == nil {
		touch = func(string) {}
	}

	// Stage the upload outside the source dir, verifying each file
	byName := make(map[string]types.PushFile, len(manifest.Files))
	for _, file := range manifest.Files {
		byName[file.Name] = file
	}
	if err := os.RemoveAll(s.stageDir); err != nil {
		return nil, err
	}
	defer os.RemoveAll(s.stageDir) //nolint:errcheck
	staged, err := s.stageUpload(upload, byName)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.dir, SourceDirMode); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck

	d := s.computeDiff(root, state, manifest)
	if len(d.conflicts) > 0 {
		return nil, &ErrConflict{Paths: d.conflicts}
	}
	var missing []string
	for _, file := range d.write {
		if _, ok := staged[file.Name]; !ok {
			missing = append(missing, file.Name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, &ErrMissing{Names: missing}
	}

	// A commit which fails part way keeps the record of what it did change:
	// the files it removed and installed are tracked as they are on disk
	partial := func(err error) (*CommitResult, error) {
		if saveErr := s.save(); saveErr != nil {
			s.state = nil // read again from the state file
		}
		return nil, err
	}

	// Remove first: a file can only replace a directory (or the reverse)
	// once the old content is gone
	deleted := 0
	for _, name := range d.remove {
		touch(name)
		if err := root.Remove(filepath.FromSlash(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return partial(fmt.Errorf("error removing %s: %w", name, err))
		}
		delete(s.hashCache, name)
		delete(state.Files, name)
		deleted++
	}
	replaced := map[string]bool{}
	for _, dir := range d.removeDir {
		replaced[dir] = true
		s.removeEmptyTree(root, dir, touch)
	}
	for _, name := range d.remove {
		s.pruneEmptyParents(root, name, replaced, touch)
	}

	for _, file := range d.write {
		if err := s.install(root, file, staged[file.Name], touch); err != nil {
			return partial(err)
		}
		state.Files[file.Name] = file.Sha256
	}

	files := make(map[string]string, len(manifest.Files))
	if manifest.NoDelete {
		for name, sha := range state.Files {
			files[name] = sha
		}
	}
	for _, file := range manifest.Files {
		if d.skipped[file.Name] {
			continue
		}
		files[file.Name] = file.Sha256
		delete(state.Tombstones, file.Name) // a user file took the name
	}
	for name := range state.Tombstones {
		if _, sent := byName[name]; !sent {
			delete(state.Tombstones, name) // the client no longer has the removed output
		}
	}
	state.Files = files
	state.Generation++
	state.LastPush = &types.DevPushInfo{Time: time.Now().UTC(), User: user, Changed: len(d.write), Deleted: deleted}
	if err := s.save(); err != nil {
		return nil, fmt.Errorf("error saving push state: %w", err)
	}
	return &CommitResult{Generation: state.Generation, Changed: len(d.write), Deleted: deleted}, nil
}

// stageUpload extracts the upload into the staging dir, one flat file per
// manifest name, checking each against the manifest's size and hash
func (s *Store) stageUpload(upload io.Reader, byName map[string]types.PushFile) (map[string]string, error) {
	staged := map[string]string{}
	if upload == nil {
		return staged, nil
	}
	reader, err := maybeGunzip(upload)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.stageDir, 0700); err != nil {
		return nil, err
	}
	// The decompressed stream is bounded as a whole: the files, their tar
	// headers and padding. Entry payloads the loop does not read itself are
	// drained by the tar reader and count against the same bound
	bounded := &boundedReader{reader: reader, remaining: MaxPushBytes + int64(len(byName)+16)*2048}
	tarReader := tar.NewReader(bounded)
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading upload: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("upload has an unsupported entry %q: only regular files are accepted", header.Name)
		}
		name := path.Clean(header.Name)
		file, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("upload has %q which is not in the manifest", header.Name)
		}
		if _, dup := staged[name]; dup {
			return nil, fmt.Errorf("upload has %q twice", name)
		}
		total += file.Size
		if total > MaxPushBytes {
			return nil, fmt.Errorf("upload is over the limit of %d bytes", int64(MaxPushBytes))
		}
		stagePath := filepath.Join(s.stageDir, fmt.Sprintf("%d", len(staged)))
		out, err := os.OpenFile(stagePath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(out, hasher), io.LimitReader(tarReader, file.Size+1))
		closeErr := out.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("error reading upload: %w", copyErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if written != file.Size || hex.EncodeToString(hasher.Sum(nil)) != file.Sha256 {
			return nil, fmt.Errorf("%q: %w", name, ErrContentMismatch)
		}
		staged[name] = stagePath
	}
	return staged, nil
}

// boundedReader fails once more than remaining bytes have been read
type boundedReader struct {
	reader    io.Reader
	remaining int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, fmt.Errorf("upload is over the push limit")
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.reader.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// maybeGunzip returns a reader over the decompressed stream when it starts
// with the gzip magic bytes, else over the stream itself
func maybeGunzip(reader io.Reader) (io.Reader, error) {
	head := make([]byte, 2)
	n, err := io.ReadFull(reader, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	joined := io.MultiReader(strings.NewReader(string(head[:n])), reader)
	if n == 2 && head[0] == 0x1f && head[1] == 0x8b {
		return gzip.NewReader(joined)
	}
	return joined, nil
}

// SourceDirMode is the mode of a managed source dir. A dev container gets
// the dir bind mounted and may run as another user than the server, so it
// is readable by all like the directories and files a push installs in it.
// The push state and the staging dir are siblings and stay private
const SourceDirMode fs.FileMode = 0755

// installMode is the permission bits a pushed file gets on the server
func installMode(file types.PushFile) fs.FileMode {
	mode := fs.FileMode(file.Mode) & 0777
	if mode == 0 {
		mode = 0644
	}
	return mode | 0600 // the server has to read and replace the file
}

// install copies a staged file into the source dir: written under a
// temporary name next to its destination, then renamed over it
func (s *Store) install(root *os.Root, file types.PushFile, stagePath string, touch func(string)) error {
	osName := filepath.FromSlash(file.Name)
	if dir := path.Dir(file.Name); dir != "." {
		// Report each directory which does not exist yet
		var created []string
		for d := dir; d != "."; d = path.Dir(d) {
			if _, err := root.Lstat(filepath.FromSlash(d)); err == nil {
				break
			}
			created = append(created, d)
		}
		slices.Reverse(created)
		for _, d := range created {
			touch(d)
		}
		if err := root.MkdirAll(filepath.FromSlash(dir), 0755); err != nil {
			return fmt.Errorf("error creating directory %s: %w", dir, err)
		}
	}

	mode := installMode(file)

	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	tmpName := path.Join(path.Dir(file.Name), tmpPrefix+hex.EncodeToString(suffix))
	osTmp := filepath.FromSlash(tmpName)
	touch(tmpName)
	touch(file.Name)

	in, err := os.Open(stagePath)
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck
	out, err := root.OpenFile(osTmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("error writing %s: %w", file.Name, err)
	}
	_, copyErr := io.Copy(out, in)
	chmodErr := out.Chmod(mode)
	closeErr := out.Close()
	if err := errors.Join(copyErr, chmodErr, closeErr); err != nil {
		_ = root.Remove(osTmp)
		return fmt.Errorf("error writing %s: %w", file.Name, err)
	}
	touch(file.Name) // again: the copy of a large file can outlast the mark
	if err := root.Rename(osTmp, osName); err != nil {
		_ = root.Remove(osTmp)
		return fmt.Errorf("error writing %s: %w", file.Name, err)
	}
	delete(s.hashCache, file.Name)
	return nil
}

// removeEmptyTree removes the directory dir and the directories below it,
// which the removal of the pushed files has emptied
func (s *Store) removeEmptyTree(root *os.Root, dir string, touch func(string)) {
	var dirs []string
	_ = fs.WalkDir(root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			dirs = append(dirs, name)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		touch(dirs[i])
		_ = root.Remove(filepath.FromSlash(dirs[i]))
	}
}

// pruneEmptyParents removes the directories of a removed file which are now
// empty, innermost first
func (s *Store) pruneEmptyParents(root *os.Root, name string, done map[string]bool, touch func(string)) {
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if done[dir] {
			continue
		}
		entries, err := fs.ReadDir(root.FS(), dir)
		if err != nil || len(entries) > 0 {
			return
		}
		done[dir] = true
		touch(dir)
		if err := root.Remove(filepath.FromSlash(dir)); err != nil {
			return
		}
	}
}
