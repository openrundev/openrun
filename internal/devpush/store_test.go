// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package devpush

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openrundev/openrun/internal/types"
)

// local is a client side source tree for tests
type local struct {
	t   *testing.T
	dir string
}

func newLocal(t *testing.T, files map[string]string) *local {
	t.Helper()
	l := &local{t: t, dir: t.TempDir()}
	for name, content := range files {
		l.write(name, content)
	}
	return l
}

func (l *local) write(name, content string) {
	l.t.Helper()
	full := filepath.Join(l.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *local) remove(name string) {
	l.t.Helper()
	if err := os.RemoveAll(filepath.Join(l.dir, filepath.FromSlash(name))); err != nil {
		l.t.Fatal(err)
	}
}

// push runs the plan and commit as the CLI does
func (l *local) push(store *Store, noDelete bool) (*CommitResult, error) {
	l.t.Helper()
	scan, err := ScanDir(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	manifest := &types.PushManifest{Files: scan.Files, NoDelete: noDelete}
	plan, err := store.Plan(manifest)
	if err != nil {
		return nil, err
	}
	var upload []types.PushFile
	for _, file := range scan.Files {
		if slices.Contains(plan.Missing, file.Name) {
			upload = append(upload, file)
		}
	}
	var buf bytes.Buffer
	if err := WriteTar(&buf, l.dir, upload); err != nil {
		l.t.Fatal(err)
	}
	return store.Commit(manifest, &buf, "tester", nil)
}

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "app_dev_test")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return NewStore(dir), dir
}

func serverFile(t *testing.T, dir, name string) (string, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		return "", false
	}
	return string(data), true
}

func writeServer(t *testing.T, dir, name, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestPushCreateUpdateDelete(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "static/a.txt": "a", "static/sub/b.txt": "b"})

	if gen, _ := store.Generation(); gen != 0 {
		t.Fatalf("new store generation = %d, want 0", gen)
	}
	res, err := l.push(store, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Generation != 1 || res.Changed != 3 || res.Deleted != 0 {
		t.Fatalf("first push = %+v", res)
	}
	if got, _ := serverFile(t, dir, "static/sub/b.txt"); got != "b" {
		t.Fatalf("static/sub/b.txt = %q", got)
	}

	// An unchanged tree uploads nothing
	res, err = l.push(store, false)
	if err != nil || res.Changed != 0 || res.Deleted != 0 || res.Generation != 2 {
		t.Fatalf("no-op push = %+v, %v", res, err)
	}

	l.write("app.star", "v2")
	l.remove("static/sub")
	res, err = l.push(store, false)
	if err != nil || res.Changed != 1 || res.Deleted != 1 {
		t.Fatalf("update push = %+v, %v", res, err)
	}
	if got, _ := serverFile(t, dir, "app.star"); got != "v2" {
		t.Fatalf("app.star = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "static", "sub")); !os.IsNotExist(err) {
		t.Fatalf("emptied directory static/sub was not removed: %v", err)
	}
	if last := store.LastPush(); last == nil || last.User != "tester" || last.Changed != 1 {
		t.Fatalf("last push = %+v", last)
	}
}

func TestPushKeepsFilesItDidNotUpload(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "old.txt": "old"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	// Container output and a server generated file appear in the source dir
	writeServer(t, dir, "target/app.jar", "jar")
	writeServer(t, dir, "config_gen.lock", "lock")
	store.RecordGenerated("config_gen.lock")

	l.remove("old.txt")
	res, err := l.push(store, false)
	if err != nil || res.Deleted != 1 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	for _, name := range []string{"target/app.jar", "config_gen.lock"} {
		if _, ok := serverFile(t, dir, name); !ok {
			t.Errorf("%s was deleted by a push which never uploaded it", name)
		}
	}
	if _, ok := serverFile(t, dir, "old.txt"); ok {
		t.Error("old.txt was not deleted")
	}

	// --no-delete keeps the file now and lets a later push remove it
	l.write("keep.txt", "k")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	l.remove("keep.txt")
	if _, err := l.push(store, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := serverFile(t, dir, "keep.txt"); !ok {
		t.Fatal("keep.txt deleted despite no_delete")
	}
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := serverFile(t, dir, "keep.txt"); ok {
		t.Fatal("keep.txt not deleted by the push after no_delete")
	}
}

func TestPushFileDirectoryReplacement(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "foo": "file", "bar/x.txt": "x", "bar/deep/y.txt": "y"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}

	// foo: file to directory; bar: directory to file
	l.remove("foo")
	l.write("foo/inner.txt", "inner")
	l.remove("bar")
	l.write("bar", "now a file")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := serverFile(t, dir, "foo/inner.txt"); got != "inner" {
		t.Fatalf("foo/inner.txt = %q", got)
	}
	if got, _ := serverFile(t, dir, "bar"); got != "now a file" {
		t.Fatalf("bar = %q", got)
	}
}

func TestPushRefusesUntrackedBlocker(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	// The server has a generated dir where the client now has a file, and a
	// generated file where the client now has a dir
	writeServer(t, dir, "out/gen.txt", "generated")
	writeServer(t, dir, "blob", "generated")
	l.write("out", "file")
	l.write("blob/x.txt", "x")
	l.write("app.star", "v2")

	scan, _ := ScanDir(l.dir)
	plan, err := store.Plan(&types.PushManifest{Files: scan.Files})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Conflicts, []string{"blob", "out"}) {
		t.Fatalf("plan conflicts = %v", plan.Conflicts)
	}
	_, err = l.push(store, false)
	var conflict *ErrConflict
	if !errors.As(err, &conflict) {
		t.Fatalf("push error = %v, want a conflict", err)
	}
	// Nothing was changed by the refused push
	if got, _ := serverFile(t, dir, "app.star"); got != "v1" {
		t.Fatalf("app.star = %q after a refused push", got)
	}
	if got, _ := serverFile(t, dir, "out/gen.txt"); got != "generated" {
		t.Fatal("untracked content was removed")
	}
	if gen, _ := store.Generation(); gen != 1 {
		t.Fatalf("generation = %d after a refused push", gen)
	}
}

func TestPushIncompleteUpload(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "a.txt": "a"})
	scan, _ := ScanDir(l.dir)
	manifest := &types.PushManifest{Files: scan.Files}

	// Only one of the two files is uploaded
	var buf bytes.Buffer
	if err := WriteTar(&buf, l.dir, scan.Files[:1]); err != nil {
		t.Fatal(err)
	}
	_, err := store.Commit(manifest, &buf, "tester", nil)
	var missing *ErrMissing
	if !errors.As(err, &missing) || len(missing.Names) != 1 {
		t.Fatalf("commit error = %v, want one missing file", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("source dir changed by an incomplete push: %v", entries)
	}

	// Content which does not match the manifest hash is refused
	l.write("a.txt", "changed after the scan")
	buf.Reset()
	bad := []types.PushFile{{Name: "a.txt", Sha256: scan.Files[0].Sha256, Size: int64(len("changed after the scan")), Mode: 0644}}
	if err := WriteTar(&buf, l.dir, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(manifest, &buf, "tester", nil); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("commit error = %v, want a content mismatch", err)
	}
}

func TestPushNameValidation(t *testing.T) {
	store, dir := newTestStore(t)
	sha := HashBytes([]byte("x"))
	for _, name := range []string{"../escape", "/abs", "a/../b", "a//b", "", ".", "a\\b", "dir/" + tmpPrefix + "x"} {
		manifest := &types.PushManifest{Files: []types.PushFile{{Name: name, Sha256: sha, Size: 1}}}
		if _, err := store.Plan(manifest); err == nil {
			t.Errorf("plan accepted the name %q", name)
		}
		if _, err := store.Commit(manifest, nil, "tester", nil); err == nil {
			t.Errorf("commit accepted the name %q", name)
		}
	}
	both := &types.PushManifest{Files: []types.PushFile{{Name: "a", Sha256: sha, Size: 1}, {Name: "a/b", Sha256: sha, Size: 1}}}
	if _, err := store.Plan(both); err == nil {
		t.Error("plan accepted a name which is both a file and a directory")
	}

	// A symlink in the source dir pointing outside is not followed
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks not available")
	}
	l := newLocal(t, map[string]string{"link/evil.txt": "evil"})
	if _, err := l.push(store, false); err == nil {
		t.Fatal("push through a symlink out of the source dir succeeded")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("push wrote outside the source dir: %v", entries)
	}
}

func TestPushGeneratedInventory(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	writeServer(t, dir, "index_gen.go.html", "generated v1")
	store.RecordGenerated("index_gen.go.html")

	generated, removed, err := store.GeneratedFiles()
	if err != nil || len(generated) != 1 || len(removed) != 0 || generated[0].Sha256 != HashBytes([]byte("generated v1")) {
		t.Fatalf("generated = %v, removed = %v, err = %v", generated, removed, err)
	}
	if data, err := store.ReadGenerated("index_gen.go.html"); err != nil || string(data) != "generated v1" {
		t.Fatalf("ReadGenerated = %q, %v", data, err)
	}
	if _, err := store.ReadGenerated("app.star"); err == nil {
		t.Fatal("ReadGenerated served a file which is not generated")
	}

	// The client pushes its synced back copy, even a modified one: the
	// server's output is not replaced and not recorded as a pushed file
	l.write("index_gen.go.html", "edited locally")
	res, err := l.push(store, false)
	if err != nil || res.Changed != 0 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	if got, _ := serverFile(t, dir, "index_gen.go.html"); got != "generated v1" {
		t.Fatalf("generated file overwritten by a push: %q", got)
	}

	// The generator removes the file: a tombstone with the last hash
	if err := os.Remove(filepath.Join(dir, "index_gen.go.html")); err != nil {
		t.Fatal(err)
	}
	store.RecordRemoved("index_gen.go.html", HashBytes([]byte("generated v1")))
	generated, removed, _ = store.GeneratedFiles()
	if len(generated) != 0 || len(removed) != 1 || removed[0].Name != "index_gen.go.html" {
		t.Fatalf("after removal: generated = %v, removed = %v", generated, removed)
	}

	// A client still holding the unmodified output does not resurrect it
	l.write("index_gen.go.html", "generated v1")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := serverFile(t, dir, "index_gen.go.html"); ok {
		t.Fatal("removed generated file was resurrected by a push")
	}

	// Once the client dropped the file the tombstone is cleared
	l.remove("index_gen.go.html")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if _, removed, _ = store.GeneratedFiles(); len(removed) != 0 {
		t.Fatalf("tombstone not cleared: %v", removed)
	}

	// A user file under the same name is then a normal file
	l.write("index_gen.go.html", "my own template")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := serverFile(t, dir, "index_gen.go.html"); got != "my own template" {
		t.Fatalf("user file under a former generated name = %q", got)
	}
}

func TestPushStateSurvivesRestart(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "gone.txt": "g"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}

	// A new store over the same dir (server restart) has the same state
	store = NewStore(dir)
	if gen, _ := store.Generation(); gen != 1 {
		t.Fatalf("generation after restart = %d", gen)
	}
	l.remove("gone.txt")
	res, err := l.push(store, false)
	if err != nil || res.Deleted != 1 {
		t.Fatalf("push after restart = %+v, %v", res, err)
	}

	// A lost state file: the app still counts as pushed, nothing is deleted
	l.write("extra.txt", "e")
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(StatePath(dir)); err != nil {
		t.Fatal(err)
	}
	store = NewStore(dir)
	if gen, _ := store.Generation(); gen != 1 {
		t.Fatalf("generation with a lost state file = %d, want 1", gen)
	}
	l.remove("extra.txt")
	res, err = l.push(store, false)
	if err != nil || res.Deleted != 0 {
		t.Fatalf("push with a lost state file = %+v, %v", res, err)
	}
	if _, ok := serverFile(t, dir, "extra.txt"); !ok {
		t.Fatal("file deleted with no stored manifest")
	}

	// An empty dir with no state file was never pushed to
	emptyStore, _ := newTestStore(t)
	if gen, _ := emptyStore.Generation(); gen != 0 {
		t.Fatalf("empty store generation = %d", gen)
	}
}

func TestPushTouchReportsChanges(t *testing.T) {
	store, _ := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "static/css/a.css": "a"})
	scan, _ := ScanDir(l.dir)
	var buf bytes.Buffer
	if err := WriteTar(&buf, l.dir, scan.Files); err != nil {
		t.Fatal(err)
	}
	var touched []string
	if _, err := store.Commit(&types.PushManifest{Files: scan.Files}, &buf, "tester", func(name string) { touched = append(touched, name) }); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"app.star", "static", "static/css", "static/css/a.css"} {
		if !slices.Contains(touched, want) {
			t.Errorf("touch not called for %s (got %v)", want, touched)
		}
	}
}

func TestScanDirIgnores(t *testing.T) {
	l := newLocal(t, map[string]string{
		"app.star":               "x",
		"static/dist/library.js": "vendored",
		"node_modules/pkg/a.js":  "dep",
		".git/config":            "git",
		"build/out.bin":          "ignored by gitignore",
		"build/keep.txt":         "re-included",
		"notes.tmp":              "ignored by openrunignore",
		".gitignore":             "build/\n",
		IgnoreFile:               "!build/\nbuild/*\n!build/keep.txt\n*.tmp\n",
	})
	scan, err := ScanDir(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, file := range scan.Files {
		names = append(names, file.Name)
	}
	want := []string{".gitignore", IgnoreFile, "app.star", "build/keep.txt", "static/dist/library.js"}
	if !slices.Equal(names, want) {
		t.Fatalf("scanned files = %v, want %v", names, want)
	}
}

// A permission change with unchanged content is pushed
func TestPushModeChange(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "run.sh": "#!/bin/sh\necho hi\n"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(l.dir, "run.sh"), 0755); err != nil {
		t.Fatal(err)
	}
	scan, _ := ScanDir(l.dir)
	plan, err := store.Plan(&types.PushManifest{Files: scan.Files})
	if err != nil || !slices.Equal(plan.Missing, []string{"run.sh"}) {
		t.Fatalf("plan after chmod: missing = %v, err = %v", plan.Missing, err)
	}
	res, err := l.push(store, false)
	if err != nil || res.Changed != 1 {
		t.Fatalf("push after chmod = %+v, %v", res, err)
	}
	info, err := os.Stat(filepath.Join(dir, "run.sh"))
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("server mode = %v, %v, want 0755", info.Mode().Perm(), err)
	}
	if res, _ = l.push(store, false); res.Changed != 0 {
		t.Fatalf("push with nothing changed = %+v", res)
	}
}

// Only regular files are accepted in the upload, and the decompressed
// stream is bounded whatever the entries are
func TestPushUploadEntryTypes(t *testing.T) {
	store, dir := newTestStore(t)
	for _, typeflag := range []byte{tar.TypeCont, tar.TypeSymlink, tar.TypeDir, tar.TypeFifo} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		header := &tar.Header{Name: "big", Typeflag: typeflag, Mode: 0644, Linkname: "/etc/passwd"}
		if typeflag == tar.TypeCont {
			header.Size = 1 << 20
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if typeflag == tar.TypeCont {
			if _, err := tw.Write(make([]byte, 1<<20)); err != nil {
				t.Fatal(err)
			}
		}
		tw.Close() //nolint:errcheck
		gz.Close() //nolint:errcheck
		_, err := store.Commit(&types.PushManifest{Files: []types.PushFile{}}, &buf, "tester", nil)
		if err == nil || !strings.Contains(err.Error(), "unsupported entry") {
			t.Errorf("upload with entry type %q: err = %v, want a refusal", typeflag, err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("source dir changed by a refused upload: %v", entries)
	}

	reader := &boundedReader{reader: bytes.NewReader(make([]byte, 100)), remaining: 10}
	if n, err := io.ReadAll(reader); err == nil || len(n) != 10 {
		t.Fatalf("bounded reader read %d bytes, err = %v", len(n), err)
	}
}

// The client side writes and deletes of generated files stay inside the
// source dir, whatever symlinks the checkout has
func TestLocalDirConfined(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.css")
	if err := os.WriteFile(victim, []byte("external"), 0644); err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(source, "static")); err != nil {
		t.Skip("symlinks not available")
	}
	if err := os.Symlink(victim, filepath.Join(source, "link.css")); err != nil {
		t.Fatal(err)
	}
	local, err := OpenLocalDir(source)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close() //nolint:errcheck

	// Through a symlinked directory, and onto a symlinked file
	for _, name := range []string{"static/victim.css", "static/new.css", "link.css"} {
		if err := local.Write(name, []byte("overwritten")); err == nil {
			t.Errorf("write of %s through a symlink succeeded", name)
		}
		if err := local.Remove(name); err == nil {
			t.Errorf("remove of %s through a symlink succeeded", name)
		}
		if _, ok := local.Hash(name); ok {
			t.Errorf("hash of %s through a symlink succeeded", name)
		}
	}
	if data, _ := os.ReadFile(victim); string(data) != "external" {
		t.Fatalf("file outside the source dir changed: %q", data)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Fatalf("files created outside the source dir: %v", entries)
	}

	// Inside the dir it works
	if err := local.Write("gen/a.txt", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if sha, ok := local.Hash("gen/a.txt"); !ok || sha != HashBytes([]byte("x")) {
		t.Fatal("hash of a written file")
	}
	if err := local.Remove("gen/a.txt"); err != nil {
		t.Fatal(err)
	}
}

// A generated file which came with the checkout was pushed as a plain file;
// when the generator removes it, the removal is still tombstoned
func TestPushGeneratedFromCheckoutRemoved(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "index_gen.go.html": "generated"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	// The generator found the file identical and never wrote it; a layout
	// change now makes it remove the file
	if err := os.Remove(filepath.Join(dir, "index_gen.go.html")); err != nil {
		t.Fatal(err)
	}
	store.RecordRemoved("index_gen.go.html", HashBytes([]byte("generated")))
	_, removed, _ := store.GeneratedFiles()
	if len(removed) != 1 || removed[0].Sha256 != HashBytes([]byte("generated")) {
		t.Fatalf("no tombstone for a removed output which came with the checkout: %v", removed)
	}
	// The client still has its copy: it is not put back
	res, err := l.push(store, false)
	if err != nil || res.Changed != 0 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	if _, ok := serverFile(t, dir, "index_gen.go.html"); ok {
		t.Fatal("removed output was pushed back")
	}
	// A removal of a file push never saw, with unreadable content, is ignored
	store.RecordRemoved("unknown.txt", "")
	if _, removed, _ = store.GeneratedFiles(); len(removed) != 1 {
		t.Fatalf("tombstones = %v", removed)
	}
}

// A source dir given as a symlink is scanned at its target
func TestScanDirSymlinkRoot(t *testing.T) {
	l := newLocal(t, map[string]string{"app.star": "x", "static/a.js": "y"})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(l.dir, link); err != nil {
		t.Skip("symlinks not available:", err)
	}
	scan, err := ScanDir(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Files) != 2 {
		t.Fatalf("scanned %d files through the symlink, want 2", len(scan.Files))
	}
}

// Nothing is read inside an excluded directory, and a nested .gitignore
// applies to its own directory only
func TestScanDirNestedIgnores(t *testing.T) {
	l := newLocal(t, map[string]string{
		"app.star":              "x",
		"node_modules/pkg/a.js": "dep",
		"sub/.gitignore":        "*.log\n/local.txt\n",
		"sub/run.log":           "ignored",
		"sub/local.txt":         "ignored",
		"sub/deep/local.txt":    "kept: the pattern is anchored to sub",
		"run.log":               "kept: outside sub",
	})
	blocked := filepath.Join(l.dir, "node_modules")
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(blocked, 0755) }) //nolint:errcheck
	scan, err := ScanDir(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, file := range scan.Files {
		names = append(names, file.Name)
	}
	want := []string{"app.star", "run.log", "sub/.gitignore", "sub/deep/local.txt"}
	if !slices.Equal(names, want) {
		t.Fatalf("scanned files = %v, want %v", names, want)
	}
}

// A commit which fails part way records the files it did install: the next
// push sees them as tracked, in the store and in the state file
func TestPushPartialFailureKeepsState(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("directory permissions do not stop root")
	}
	store, dir := newTestStore(t)
	client := newLocal(t, map[string]string{"app.star": "v1", "ro/keep.txt": "keep"})
	if _, err := client.push(store, false); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(dir, "ro")
	if err := os.Chmod(readOnly, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnly, 0755) })

	client.write("added.txt", "new")     // installed
	client.write("ro/blocked.txt", "no") // fails: its directory is read only
	if _, err := client.push(store, false); err == nil {
		t.Fatal("commit into a read only directory succeeded")
	}
	if content, ok := serverFile(t, dir, "added.txt"); !ok || content != "new" {
		t.Fatalf("added.txt = %q, %v", content, ok)
	}
	for _, opened := range []*Store{store, NewStore(dir)} { // in memory, and from the state file
		state, err := opened.load()
		if err != nil {
			t.Fatal(err)
		}
		if state.Files["added.txt"] != HashBytes([]byte("new")) || state.Generation != 1 {
			t.Fatalf("state after the failed commit: generation %d, files %v", state.Generation, state.Files)
		}
		if _, tracked := state.Files["ro/blocked.txt"]; tracked {
			t.Fatal("the file which was not installed is tracked")
		}
	}

	if err := os.Chmod(readOnly, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := client.push(store, false); err != nil {
		t.Fatalf("push after the failure was fixed: %v", err)
	}
	if content, _ := serverFile(t, dir, "ro/blocked.txt"); content != "no" {
		t.Fatalf("ro/blocked.txt = %q", content)
	}
}

func TestPushRejectsUpperCaseHash(t *testing.T) {
	store, _ := newTestStore(t)
	sha := strings.ToUpper(HashBytes([]byte("x")))
	manifest := &types.PushManifest{Files: []types.PushFile{{Name: "a.txt", Sha256: sha, Size: 1, Mode: 0644}}}
	if _, err := store.Plan(manifest); err == nil || !strings.Contains(err.Error(), "invalid sha256") {
		t.Fatalf("plan with an upper case hash: %v", err)
	}
}

// The export has the pushed and the generated files, and nothing else which
// is in the source dir
func TestExport(t *testing.T) {
	store, dir := newTestStore(t)
	l := newLocal(t, map[string]string{"app.star": "v1", "static/a.txt": "a"})
	if _, err := l.push(store, false); err != nil {
		t.Fatal(err)
	}
	writeServer(t, dir, "config_gen.lock", "lock")
	store.RecordGenerated("config_gen.lock")
	writeServer(t, dir, "data/output.db", "written by the container")
	writeServer(t, dir, "gone_gen.go.html", "generated")
	store.RecordGenerated("gone_gen.go.html")
	if err := os.Remove(filepath.Join(dir, "gone_gen.go.html")); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	count, err := store.Export(dest)
	if err != nil || count != 3 {
		t.Fatalf("Export = %d, %v", count, err)
	}
	for name, want := range map[string]string{"app.star": "v1", "static/a.txt": "a", "config_gen.lock": "lock"} {
		if got, ok := serverFile(t, dest, name); !ok || got != want {
			t.Errorf("exported %s = %q, %t", name, got, ok)
		}
	}
	if _, ok := serverFile(t, dest, "data/output.db"); ok {
		t.Error("a file no push uploaded was exported")
	}
	// The destination has to be empty: nothing is overwritten
	if _, err := store.Export(dest); err == nil {
		t.Error("Export over an existing file succeeded")
	}
}

// A file which shrank or went away after the scan ends the upload with
// ErrSourceChanged, which the client retries from a new scan
func TestWriteTarSourceChanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("0123456789"), 0644); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanDir(dir)
	if err != nil || len(scan.Files) != 1 {
		t.Fatalf("scan = %+v, %v", scan, err)
	}
	if err := WriteTar(io.Discard, dir, scan.Files); err != nil {
		t.Fatalf("WriteTar of an unchanged source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("012"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := WriteTar(io.Discard, dir, scan.Files); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("WriteTar of a shrunk file: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if err := WriteTar(io.Discard, dir, scan.Files); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("WriteTar of a removed file: %v", err)
	}
}

// Two server nodes sharing the source dir each have a store over it: a push
// through one is seen by the other
func TestStoreSeesOtherNodeState(t *testing.T) {
	first, dir := newTestStore(t)
	second := NewStore(dir)
	if gen, err := second.Generation(); err != nil || gen != 0 {
		t.Fatalf("generation before any push = %d, %v", gen, err)
	}
	l := newLocal(t, map[string]string{"app.star": "v1"})
	if _, err := l.push(first, false); err != nil {
		t.Fatal(err)
	}
	if gen, err := second.Generation(); err != nil || gen != 1 {
		t.Fatalf("generation on the other node after a push = %d, %v", gen, err)
	}
	// A push through the other node builds on that manifest: the file the
	// first push uploaded and this one omits is deleted
	l2 := newLocal(t, map[string]string{"other.star": "v2"})
	res, err := l2.push(second, false)
	if err != nil || res.Generation != 2 || res.Deleted != 1 {
		t.Fatalf("push through the other node = %+v, %v", res, err)
	}
	if gen, _ := first.Generation(); gen != 2 {
		t.Fatalf("generation on the first node = %d", gen)
	}

	// A state file which cannot be read is an error every time, not the
	// state from before it
	good, err := os.ReadFile(StatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StatePath(dir), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := first.Generation(); err == nil {
			t.Fatal("an unreadable state file was answered from the cached state")
		}
	}
	if err := os.WriteFile(StatePath(dir), good, 0600); err != nil {
		t.Fatal(err)
	}
	if gen, err := first.Generation(); err != nil || gen != 2 {
		t.Fatalf("generation after the state file was restored = %d, %v", gen, err)
	}
}
