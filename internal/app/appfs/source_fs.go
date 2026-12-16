// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package appfs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// ReadableFS is the interface for the file system used by app to read source files
type ReadableFS interface {
	fs.FS
	fs.ReadFileFS
	fs.GlobFS
	// Stat returns the stats for the named file.
	Stat(name string) (fs.FileInfo, error)
	StatNoSpec(name string) (fs.FileInfo, error)   // Stat the FS without looking at spec files
	Reset()                                        // Used to reset the file system transaction for the DbFs, no-op for others
	StaticFiles() []string                         // Return list of static files
	FileHash(excludeGlob []string) (string, error) // Return a hash of the source file contents
	CreateTempSourceDir() (string, error)          // Create a temporary directory with source files
}

type CompressedReader interface {
	ReadCompressed() (data []byte, compressionType string, err error)
}

// WritableFS is the interface for the writable underlying file system used by AppFS
type WritableFS interface {
	ReadableFS
	Write(name string, bytes []byte) error
	Remove(name string) error
}

// SourceFs is the implementation of source file system
type SourceFs struct {
	*types.Logger
	ReadableFS
	Root  string
	isDev bool

	staticFiles []string
	mu          sync.RWMutex
	nameToHash  map[string]string    // lookup (path to hash path)
	hashToName  map[string][2]string // reverse lookup (hash path to path)

	selfWritesMu sync.Mutex
	selfWrites   map[string]time.Time // files written by the app itself (WritableSourceFs)

	// generatedHook, when set, is told about every file the app itself
	// writes into or removes from the source dir (see SetGeneratedHook)
	generatedHook atomic.Pointer[GeneratedHook]
}

// GeneratedHook receives the outputs an app generates into its source dir.
// For a removal, sha is the hex sha256 of the file's last content, empty
// when it could not be read
type GeneratedHook func(name string, removed bool, sha string)

// SetGeneratedHook registers the receiver of the app's generated file
// writes and removals. The source push of managed dev apps keeps its
// inventory of server outputs from these
func (f *SourceFs) SetGeneratedHook(hook GeneratedHook) {
	if hook == nil {
		f.generatedHook.Store(nil)
		return
	}
	f.generatedHook.Store(&hook)
}

// RegisterGenerated reports name as an output generated into the source dir
// by something other than a WritableSourceFs write: an external process
// which writes its output file itself
func (f *SourceFs) RegisterGenerated(name string) {
	if hook := f.generatedHook.Load(); hook != nil {
		(*hook)(path.Clean(name), false, "")
	}
}

// MarkSelfWrite marks name (slash separated, relative to Root) as about to
// be changed by the server itself, so the dev-mode file watcher does not
// take the resulting event for a user edit. Used by the source push, which
// reloads the app once after it has written all the files
func (f *SourceFs) MarkSelfWrite(name string) {
	f.recordSelfWrite(name)
}

// selfWriteWindow is how long a self-written path keeps matching IsSelfWrite.
// fsnotify delivers the echo events within milliseconds of the write; the
// window just needs to comfortably cover scheduling delays.
const selfWriteWindow = 2 * time.Second

// recordSelfWrite marks name as written by the app itself, so the dev-mode
// file watcher can tell the resulting fsnotify echo event apart from a user
// edit (which must trigger a reload).
func (f *SourceFs) recordSelfWrite(name string) {
	f.selfWritesMu.Lock()
	defer f.selfWritesMu.Unlock()
	if f.selfWrites == nil {
		f.selfWrites = make(map[string]time.Time)
	}
	f.selfWrites[path.Clean(name)] = time.Now()
}

// IsSelfWrite reports whether the app itself recently wrote name (slash
// separated, relative to Root). Entries expire after selfWriteWindow, so a
// later user edit of the same file is seen as a real change.
func (f *SourceFs) IsSelfWrite(name string) bool {
	f.selfWritesMu.Lock()
	defer f.selfWritesMu.Unlock()
	cutoff := time.Now().Add(-selfWriteWindow)
	for p, writeTime := range f.selfWrites {
		if writeTime.Before(cutoff) {
			delete(f.selfWrites, p)
		}
	}
	_, ok := f.selfWrites[path.Clean(name)]
	return ok
}

var _ ReadableFS = (*SourceFs)(nil)

// Close releases any resources held by the underlying file system, such as
// the cached root directory handle of a DiskReadFS.
func (f *SourceFs) Close() error {
	if closer, ok := f.ReadableFS.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type WritableSourceFs struct {
	*SourceFs
}

var _ WritableFS = (*WritableSourceFs)(nil)

func (w *WritableSourceFs) Write(name string, bytes []byte) error {
	if !w.isDev {
		return fmt.Errorf("cannot write to source fs")
	}
	wfs, ok := w.ReadableFS.(WritableFS)
	if !ok {
		return fmt.Errorf("cannot write to source fs (not writable mode)")
	}
	// Record before writing so the fsnotify event cannot arrive first
	w.recordSelfWrite(name)
	if err := wfs.Write(name, bytes); err != nil {
		return err
	}
	if hook := w.generatedHook.Load(); hook != nil {
		(*hook)(path.Clean(name), false, "")
	}
	return nil
}

func (w *WritableSourceFs) Remove(name string) error {
	if !w.isDev {
		return fmt.Errorf("cannot remove file from source fs")
	}
	wfs, ok := w.ReadableFS.(WritableFS)
	if !ok {
		return fmt.Errorf("cannot remove file from source fs (not writable mode)")
	}
	w.recordSelfWrite(name)
	hook := w.generatedHook.Load()
	sha := ""
	if hook != nil {
		if data, err := wfs.ReadFile(name); err == nil {
			sum := sha256.Sum256(data)
			sha = hex.EncodeToString(sum[:])
		}
	}
	if err := wfs.Remove(name); err != nil {
		return err
	}
	if hook != nil {
		(*hook)(path.Clean(name), true, sha)
	}
	return nil
}

func NewSourceFs(logger *types.Logger, dir string, fs ReadableFS, isDev bool) (*SourceFs, error) {
	staticFiles := fs.StaticFiles()

	return &SourceFs{
		Logger:      logger,
		Root:        dir,
		ReadableFS:  fs,
		isDev:       isDev,
		staticFiles: staticFiles,

		// File hashing code based on https://github.com/benbjohnson/hashfs/blob/main/hashfs.go
		// Copyright (c) 2020 Ben Johnson. MIT License
		nameToHash: make(map[string]string),
		hashToName: make(map[string][2]string)}, nil
}

func (f *SourceFs) StaticFiles() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.staticFiles
}

func (f *SourceFs) ClearCache() {
	// A dev app's source dir changes under the app: files added since the
	// app object was built (a source push fills a dir which was empty then)
	// have to show up in the static file inventory of the next reload
	var staticFiles []string
	if f.isDev {
		staticFiles = f.ReadableFS.StaticFiles()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.nameToHash)
	clear(f.hashToName)
	if f.isDev {
		f.staticFiles = staticFiles
	}
}

func (f *SourceFs) Glob(pattern string) ([]string, error) {
	return fs.Glob(f.ReadableFS, pattern)
}

func (f *SourceFs) ParseFS(funcMap template.FuncMap, patterns ...string) (*template.Template, error) {
	return template.New("openrunapp").Funcs(funcMap).ParseFS(f.ReadableFS, patterns...)
}

func (f *SourceFs) Stat(name string) (fs.FileInfo, error) {
	return f.ReadableFS.Stat(name)
}

// Open returns a reference to the named file.
// If name is a hash name then the underlying file is used.
func (f *SourceFs) Open(name string) (fs.File, error) {
	fi, _, err := f.open(name)
	return fi, err
}

func (f *SourceFs) open(name string) (_ fs.File, hash string, err error) {
	// Parse filename to see if it contains a hash.
	// If so, check if hash name matches.
	base, hash := f.ParseName(name)
	if hash != "" && f.HashName(base) == name {
		name = base
	}

	fi, err := f.ReadableFS.Open(name)
	return fi, hash, err
}

// HashName returns the hash name for a path, if exists.
// Otherwise returns the original path.
func (f *SourceFs) HashName(name string) string {
	// Lookup cached formatted name, if exists.
	f.mu.RLock()
	if s := f.nameToHash[name]; s != "" {
		f.mu.RUnlock()
		return s
	}
	f.mu.RUnlock()

	// Read file contents. Return original filename if we receive an error.
	buf, err := fs.ReadFile(f.ReadableFS, name)
	if err != nil {
		f.Warn().Err(err).Str("file", name).Msg("error reading file for hash name, using original name")
		return name
	}

	// Compute hash and build filename.
	hash := sha256.Sum256(buf)
	hashhex := hex.EncodeToString(hash[:])
	hashname := FormatName(name, hashhex)

	// Store in lookups.
	f.mu.Lock()
	f.nameToHash[name] = hashname
	f.hashToName[hashname] = [2]string{name, hashhex}
	f.mu.Unlock()

	return hashname
}

// FormatName returns a hash name that inserts hash before the filename's
// extension. If no extension exists on filename then the hash is appended.
// Returns blank string the original filename if hash is blank. Returns a blank
// string if the filename is blank.
func FormatName(filename, hash string) string {
	if filename == "" {
		return ""
	} else if hash == "" {
		return filename
	}

	dir, base := path.Split(filename)
	if i := strings.Index(base, "."); i != -1 {
		return path.Join(dir, fmt.Sprintf("%s-%s%s", base[:i], hash, base[i:]))
	}
	return path.Join(dir, fmt.Sprintf("%s-%s", base, hash))
}

// ParseName splits formatted hash filename into its base & hash components.
func (f *SourceFs) ParseName(filename string) (base, hash string) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if hashed, ok := f.hashToName[filename]; ok {
		return hashed[0], hashed[1]
	}

	return ParseName(filename)
}

// ParseName splits formatted hash filename into its base & hash components.
func ParseName(filename string) (base, hash string) {
	if filename == "" {
		return "", ""
	}

	dir, base := path.Split(filename)

	// Extract pre-hash & extension.
	pre, ext := base, ""
	if i := strings.Index(base, "."); i != -1 {
		pre = base[:i]
		ext = base[i:]
	}

	// If prehash doesn't contain the hash, then exit.
	if !hashSuffixRegex.MatchString(pre) {
		return filename, ""
	}

	return path.Join(dir, pre[:len(pre)-65]+ext), pre[len(pre)-64:]
}

var hashSuffixRegex = regexp.MustCompile(`-[0-9a-f]{64}`)

// FileServer returns an http.Handler for serving FS files. It provides a
// simplified implementation of http.FileServer which is used to aggressively
// cache files on the client since the file hash is in the filename.
//
// Because FileServer is focused on small known path files, several features
// of http.FileServer have been removed including canonicalizing directories,
// defaulting index.html pages, precondition checks, & content range headers.
func FileServer(fsys *SourceFs, indexPage string) http.Handler {
	return &fsHandler{fsys: fsys, indexPage: indexPage}
}

func FileServerSingle(fsys *SourceFs, indexPage string) http.Handler {
	return &fsHandler{fsys: fsys, indexPage: indexPage, singleFile: true}
}

type fsHandler struct {
	fsys       *SourceFs
	indexPage  string
	singleFile bool
}

func (h *fsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Clean up filename based on URL path.
	filename := r.URL.Path
	filename = strings.TrimPrefix(filename, "/")
	if filename == "" || filename == "/" || filename == "." {
		filename = h.indexPage
	} else {
		cleanName, err := system.CleanRelativePath(filename)
		if err != nil {
			http.Error(w, "404 page not found", http.StatusNotFound)
			return
		}
		filename = cleanName
	}

	if h.singleFile && filename != h.indexPage {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}

	// Read file from attached file system.
	f, hash, err := h.fsys.open(filename)
	if os.IsNotExist(err) {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "500 Error serving static file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close() //nolint:errcheck

	// Fetch file info. Disallow directories from being displayed.
	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		return
	} else if fi.IsDir() {
		http.Error(w, "403 Forbidden", http.StatusForbidden)
		return
	}

	// Cache the file aggressively if the file contains a hash.
	if hash != "" {
		w.Header().Set("Cache-Control", `public, max-age=31536000`)
		w.Header().Set("ETag", "\""+hash+"\"")
	}

	seeker, ok := f.(io.ReadSeeker)
	if !ok {
		http.Error(w, "500 Filesystem does not implement Seek interface", http.StatusInternalServerError)
		return
	}

	ServeFile(w, r, filename, fi.ModTime(), seeker)
}

const COMPRESSION_TYPE = "br" // brotli uses br as the encoding type

// ServeFile writes the file contents to the response. If the file is stored brotli compressed,
// the client accepts brotli and there are no Range headers, the compressed data is sent as is,
// without the need to decompress it. Otherwise the uncompressed contents are served using
// http.ServeContent. Headers like Cache-Control and ETag have to be set by the caller.
func ServeFile(w http.ResponseWriter, r *http.Request, filename string, modtime time.Time, content io.ReadSeeker) {
	served, err := serveCompressed(w, r, filename, modtime, content)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if served {
		return
	}

	http.ServeContent(w, r, filename, modtime, content)
}

// acceptsBrotli checks whether the Accept-Encoding header allows a brotli encoded response
func acceptsBrotli(r *http.Request) bool {
	for _, headerValue := range r.Header.Values("Accept-Encoding") {
		for _, entry := range strings.Split(headerValue, ",") {
			coding, params, _ := strings.Cut(entry, ";")
			if strings.ToLower(strings.TrimSpace(coding)) != COMPRESSION_TYPE {
				continue
			}

			// br is accepted, unless it is disabled with a zero qvalue (like br;q=0)
			for _, param := range strings.Split(params, ";") {
				name, value, _ := strings.Cut(param, "=")
				if strings.ToLower(strings.TrimSpace(name)) != "q" {
					continue
				}
				if q, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && q <= 0 {
					return false
				}
			}
			return true
		}
	}

	return false
}

var unixEpochTime = time.Unix(0, 0)

// sniffLen is the number of bytes http.DetectContentType looks at
const sniffLen = 512

// compressedContentType returns the content type for a brotli compressed file. The file extension
// is used if it is a known one, otherwise the type is detected from the start of the uncompressed
// data (same as what http.ServeContent does). Only the first block of the data is decompressed.
func compressedContentType(filename string, data []byte) (string, error) {
	if contentType := mime.TypeByExtension(filepath.Ext(filename)); contentType != "" {
		return contentType, nil
	}

	buf := make([]byte, sniffLen)
	n, err := io.ReadFull(brotli.NewReader(bytes.NewReader(data)), buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", fmt.Errorf("error decompressing %s: %w", filename, err)
	}
	return http.DetectContentType(buf[:n]), nil
}

// etagWeakMatch does the weak comparison of two entity tags
func etagWeakMatch(a, b string) bool {
	return strings.TrimPrefix(a, "W/") == strings.TrimPrefix(b, "W/")
}

// etagStrongMatch does the strong comparison of two entity tags, weak tags never match
func etagStrongMatch(a, b string) bool {
	return a == b && strings.HasPrefix(a, `"`)
}

// scanETag parses one entity tag (like "abc" or W/"abc") from the start of s. It returns the
// tag and the rest of the string, the tag is empty if s does not start with a valid entity tag.
// Commas and * are valid characters inside the quotes, so the list cannot be split on commas.
func scanETag(s string) (etag string, remain string) {
	start := 0
	if strings.HasPrefix(s, "W/") {
		start = 2
	}
	if len(s[start:]) < 2 || s[start] != '"' {
		return "", ""
	}
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 0x21 || c >= 0x23 && c <= 0x7E || c >= 0x80:
			// etagc character (RFC 9110 section 8.8.3)
		case c == '"':
			return s[:i+1], s[i+1:]
		default:
			return "", ""
		}
	}
	return "", ""
}

// etagListMatch checks whether any entity tag in the header values matches the etag,
// a * entry matches any existing file (even if it has no etag)
func etagListMatch(headerValues []string, etag string, match func(a, b string) bool) bool {
	for _, buf := range headerValues {
		for {
			buf = strings.TrimLeft(buf, " \t")
			if buf == "" {
				break
			}
			if buf[0] == ',' {
				buf = buf[1:]
				continue
			}
			if buf[0] == '*' {
				return true
			}
			candidate, remain := scanETag(buf)
			if candidate == "" {
				// Not a valid entity tag, ignore the rest of the value
				break
			}
			if etag != "" && match(candidate, etag) {
				return true
			}
			buf = remain
		}
	}
	return false
}

// checkPreconditions evaluates the conditional request headers (If-Match, If-Unmodified-Since,
// If-None-Match and If-Modified-Since) against the ETag response header (if set by the caller)
// and the modtime. It returns the status to respond with: 304 Not Modified, 412 Precondition
// Failed, or zero if the file has to be served. This follows the checks which http.ServeContent
// does for the uncompressed case (RFC 9110 section 13.2.2).
func checkPreconditions(w http.ResponseWriter, r *http.Request, modtime time.Time) int {
	etag := w.Header().Get("ETag")
	hasModtime := !modtime.IsZero() && !modtime.Equal(unixEpochTime)
	// The Last-Modified header has second level granularity
	modtime = modtime.Truncate(time.Second)
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead

	if ifMatch := r.Header.Values("If-Match"); len(ifMatch) > 0 {
		// If-Match takes precedence, If-Unmodified-Since is ignored when it is set
		if !etagListMatch(ifMatch, etag, etagStrongMatch) {
			return http.StatusPreconditionFailed
		}
	} else if hasModtime {
		if since, err := http.ParseTime(r.Header.Get("If-Unmodified-Since")); err == nil && modtime.After(since) {
			return http.StatusPreconditionFailed
		}
	}

	if noneMatch := r.Header.Values("If-None-Match"); len(noneMatch) > 0 {
		// If-None-Match takes precedence, If-Modified-Since is ignored when it is set
		if etagListMatch(noneMatch, etag, etagWeakMatch) {
			if isRead {
				return http.StatusNotModified
			}
			return http.StatusPreconditionFailed
		}
	} else if hasModtime && isRead {
		if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !modtime.After(since) {
			return http.StatusNotModified
		}
	}

	return 0
}

// serveCompressed checks if the compressed file data can be streamed directly to the client, without
// the need to decompress and then recompress. If the client accepts brotli compressed data and there are no
// range headers, then this optimization can be used. Returns false if nothing was written to the response,
// the caller has to serve the uncompressed contents in that case.
func serveCompressed(w http.ResponseWriter, r *http.Request, filename string, modtime time.Time, content io.ReadSeeker) (bool, error) {
	compressedReader, ok := content.(CompressedReader)
	if !ok {
		// Disk backed files are not stored compressed, skip the header checks
		return false, nil
	}

	data, compressionType, err := compressedReader.ReadCompressed()
	if err != nil {
		return false, err
	}

	if compressionType != COMPRESSION_TYPE {
		// the data is not compressed with brotli, fallback to http.ServeContent
		return false, nil
	}

	// The response for this file depends on the request Accept-Encoding. Set Vary on the
	// uncompressed response also, so that shared caches keep the two variants apart
	w.Header().Add("Vary", "Accept-Encoding")

	if r.Header.Get("Range") != "" || !acceptsBrotli(r) {
		// Range headers are being used or brotli is not accepted, fallback to http.ServeContent
		return false, nil
	}

	if !modtime.IsZero() && !modtime.Equal(unixEpochTime) {
		w.Header().Set("Last-Modified", modtime.UTC().Format(http.TimeFormat))
	}

	switch checkPreconditions(w, r, modtime) {
	case http.StatusNotModified:
		w.WriteHeader(http.StatusNotModified)
		return true, nil
	case http.StatusPreconditionFailed:
		w.WriteHeader(http.StatusPreconditionFailed)
		return true, nil
	}

	contentType := w.Header().Get("Content-Type")
	if contentType == "" {
		contentType, err = compressedContentType(filename, data)
		if err != nil {
			return false, err
		}
		w.Header().Set("Content-Type", contentType)
	}
	w.Header().Set("Content-Encoding", COMPRESSION_TYPE)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-OpenRun-Compressed", "true")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(data) //nolint:errcheck
	}

	return true, nil
}
