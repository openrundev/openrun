// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package appfs

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

// compressedTestFile is a brotli compressed file, like the files served from the metadata db
type compressedTestFile struct {
	*bytes.Reader
	compressed      []byte
	compressionType string
}

func (c *compressedTestFile) ReadCompressed() ([]byte, string, error) {
	return c.compressed, c.compressionType, nil
}

func newCompressedTestFile(t *testing.T, content []byte) *compressedTestFile {
	t.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	return &compressedTestFile{Reader: bytes.NewReader(content), compressed: buf.Bytes(), compressionType: COMPRESSION_TYPE}
}

func decompress(t *testing.T, data []byte) []byte {
	t.Helper()
	out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestServeFileCompressed(t *testing.T) {
	content := []byte("<html><body>" + strings.Repeat("hello world ", 200) + "</body></html>")
	modtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const etag = `"abcd"`

	tests := []struct {
		name           string
		filename       string
		method         string
		headers        map[string]string
		setEtag        bool
		wantStatus     int
		wantCompressed bool
		wantType       string
		wantEmptyBody  bool
	}{
		{name: "brotli accepted", filename: "a.html", headers: map[string]string{"Accept-Encoding": "gzip, deflate, br, zstd"},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "brotli with qvalue", filename: "a.html", headers: map[string]string{"Accept-Encoding": "gzip;q=0.5, BR;q=1.0"},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "brotli disabled", filename: "a.html", headers: map[string]string{"Accept-Encoding": "gzip, br;q=0"},
			wantStatus: 200, wantType: "text/html"},
		{name: "no accept encoding", filename: "a.html", wantStatus: 200, wantType: "text/html"},
		{name: "unknown extension is sniffed", filename: "a.unknownext", headers: map[string]string{"Accept-Encoding": "br"},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "unknown extension uncompressed", filename: "a.unknownext", wantStatus: 200, wantType: "text/html"},
		{name: "range request", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "Range": "bytes=0-9"},
			wantStatus: 206, wantType: "text/html"},
		{name: "head request", filename: "a.html", method: http.MethodHead, headers: map[string]string{"Accept-Encoding": "br"},
			wantStatus: 200, wantCompressed: true, wantType: "text/html", wantEmptyBody: true},
		{name: "etag match", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"other", W/"abcd"`},
			wantStatus: 304, wantEmptyBody: true},
		{name: "etag mismatch", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"other"`},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "etag mismatch ignores modified since", filename: "a.html", setEtag: true,
			headers:    map[string]string{"Accept-Encoding": "br", "If-None-Match": `"other"`, "If-Modified-Since": modtime.Format(http.TimeFormat)},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "not modified since", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Modified-Since": modtime.Format(http.TimeFormat)},
			wantStatus: 304, wantEmptyBody: true},
		{name: "wildcard none match without etag", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": "*"},
			wantStatus: 304, wantEmptyBody: true},
		{name: "wildcard none match on post", filename: "a.html", method: http.MethodPost, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": "*"},
			wantStatus: 412, wantEmptyBody: true},
		{name: "if match mismatch", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-Match": `"other"`},
			wantStatus: 412, wantEmptyBody: true},
		{name: "if match without etag", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Match": `"abcd"`},
			wantStatus: 412, wantEmptyBody: true},
		{name: "if match weak tag", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-Match": `W/"abcd"`},
			wantStatus: 412, wantEmptyBody: true},
		{name: "if match", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-Match": `"other", "abcd"`},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "if match wildcard without etag", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Match": "*"},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "stale unmodified since", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Unmodified-Since": modtime.Add(-time.Hour).Format(http.TimeFormat)},
			wantStatus: 412, wantEmptyBody: true},
		{name: "unmodified since", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Unmodified-Since": modtime.Format(http.TimeFormat)},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "none match tag with comma and star", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"foo,*,bar"`},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "if match tag with comma and star", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-Match": `"foo,*,bar"`},
			wantStatus: 412, wantEmptyBody: true},
		{name: "none match tag with embedded etag", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"x,"abcd",y"`},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "none match list without spaces", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"a,b",W/"other","abcd"`},
			wantStatus: 304, wantEmptyBody: true},
		{name: "none match invalid tag", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `abcd, "abcd"`},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
		{name: "none match star after tags", filename: "a.html", setEtag: true, headers: map[string]string{"Accept-Encoding": "br", "If-None-Match": `"other", *`},
			wantStatus: 304, wantEmptyBody: true},
		{name: "modified since", filename: "a.html", headers: map[string]string{"Accept-Encoding": "br", "If-Modified-Since": modtime.Add(-time.Hour).Format(http.TimeFormat)},
			wantStatus: 200, wantCompressed: true, wantType: "text/html"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			r := httptest.NewRequest(method, "/"+tc.filename, nil)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			if tc.setEtag {
				w.Header().Set("ETag", etag)
			}

			ServeFile(w, r, tc.filename, modtime, newCompressedTestFile(t, content))

			resp := w.Result()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("expected status %d, got %d: %s", tc.wantStatus, resp.StatusCode, body)
			}

			// The status has to be the same as what http.ServeContent gives for the uncompressed file
			ref := httptest.NewRecorder()
			if tc.setEtag {
				ref.Header().Set("ETag", etag)
			}
			http.ServeContent(ref, r, tc.filename, modtime, bytes.NewReader(content))
			if ref.Code != resp.StatusCode {
				t.Fatalf("status %d differs from http.ServeContent status %d", resp.StatusCode, ref.Code)
			}
			if vary := resp.Header.Get("Vary"); vary != "Accept-Encoding" {
				t.Errorf("expected Vary Accept-Encoding, got %q", vary)
			}
			if lm := resp.Header.Get("Last-Modified"); lm != modtime.Format(http.TimeFormat) {
				t.Errorf("unexpected Last-Modified %q", lm)
			}
			gotCompressed := resp.Header.Get("Content-Encoding") == COMPRESSION_TYPE
			if gotCompressed != tc.wantCompressed {
				t.Fatalf("expected compressed %t, got %t", tc.wantCompressed, gotCompressed)
			}
			if tc.wantType != "" && !strings.HasPrefix(resp.Header.Get("Content-Type"), tc.wantType) {
				t.Errorf("expected content type %s, got %q", tc.wantType, resp.Header.Get("Content-Type"))
			}

			switch {
			case tc.wantEmptyBody:
				if len(body) != 0 {
					t.Errorf("expected empty body, got %d bytes", len(body))
				}
			case tc.wantStatus == http.StatusPartialContent:
				if !bytes.Equal(body, content[:10]) {
					t.Errorf("unexpected range body %q", body)
				}
			case tc.wantCompressed:
				if !bytes.Equal(decompress(t, body), content) {
					t.Errorf("compressed body does not match the content")
				}
			default:
				if !bytes.Equal(body, content) {
					t.Errorf("body does not match the content")
				}
			}
		})
	}
}

// TestServeFileUncompressed checks files which have no brotli data (disk files, small db files)
func TestServeFileUncompressed(t *testing.T) {
	content := []byte("body { color: red; }")
	files := map[string]io.ReadSeeker{
		"disk file":     bytes.NewReader(content),
		"small db file": &compressedTestFile{Reader: bytes.NewReader(content), compressed: content, compressionType: ""},
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/a.css", nil)
			r.Header.Set("Accept-Encoding", "br")
			w := httptest.NewRecorder()
			ServeFile(w, r, "a.css", time.Time{}, file)

			resp := w.Result()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(body, content) {
				t.Fatalf("unexpected response %d %q", resp.StatusCode, body)
			}
			if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Vary") != "" {
				t.Errorf("unexpected headers %v", resp.Header)
			}
		})
	}
}
