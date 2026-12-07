// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"bytes"
	"io"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/openrundev/openrun/internal/app/appfs"
)

// TestDbFileReaderSeekAfterReadCompressed verifies that the Read/Seek path still works
// after ReadCompressed. The static file handler calls ReadCompressed first and then falls
// back to http.ServeContent (for example when the file extension has no known mime type),
// which fails with "seeker can't seek" if the compressed data was consumed.
func TestDbFileReaderSeekAfterReadCompressed(t *testing.T) {
	content := []byte("hello static file contents")
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name            string
		compressionType string
		data            []byte
	}{
		{"brotli", appfs.COMPRESSION_TYPE, buf.Bytes()},
		{"uncompressed", "", content},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewDBFile("test.unknownext", tc.compressionType, tc.data, DbFileInfo{})
			for i := 0; i < 2; i++ {
				data, compressionType, err := f.ReadCompressed()
				if err != nil {
					t.Fatal(err)
				}
				if compressionType != tc.compressionType || !bytes.Equal(data, tc.data) {
					t.Fatalf("unexpected compressed data on call %d", i)
				}
			}

			size, err := f.Seek(0, io.SeekEnd)
			if err != nil {
				t.Fatalf("seek failed: %v", err)
			}
			if size != int64(len(content)) {
				t.Fatalf("expected size %d, got %d", len(content), size)
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(f)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("expected %q, got %q", content, got)
			}
		})
	}
}
