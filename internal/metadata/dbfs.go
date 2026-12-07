// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/types"
)

type DbFs struct {
	*types.Logger
	fileStore *FileStore
	fileInfo  map[string]DbFileInfo
	specFiles types.SpecFiles
}

var _ appfs.ReadableFS = (*DbFs)(nil)

func NewDbFs(logger *types.Logger, fileStore *FileStore, specFiles types.SpecFiles) (*DbFs, error) {
	fileInfo, error := fileStore.getFileInfo()
	if error != nil {
		return nil, error
	}
	return &DbFs{
		Logger:    logger,
		fileStore: fileStore,
		fileInfo:  fileInfo,
		specFiles: specFiles,
	}, nil
}

type DbFile struct {
	name   string
	fi     DbFileInfo
	reader *DbFileReader
}

var _ fs.File = (*DbFile)(nil)

func NewDBFile(name string, compressionType string, data []byte, fi DbFileInfo) *DbFile {
	reader := NewDbFileReader(compressionType, data)
	return &DbFile{name: name, fi: fi, reader: reader}
}

func (f *DbFile) Read(dst []byte) (int, error) {
	return f.reader.Read(dst)
}

func (f *DbFile) Name() string {
	return f.name
}

func (f *DbFile) Stat() (fs.FileInfo, error) {
	return &f.fi, nil
}

func (f *DbFile) Seek(offset int64, whence int) (int64, error) {
	// Seek is called by http.ServeContent in source_fs for the unoptimized case only
	// The data is decompressed and then recompressed if required in the unoptimized case
	return f.reader.Seek(offset, whence)
}

func (f *DbFile) ReadCompressed() ([]byte, string, error) {
	return f.reader.ReadCompressed()
}

func (f *DbFile) Close() error {
	return nil
}

type DbFileReader struct {
	compressionType    string
	data               []byte // the raw (possibly compressed) file contents
	compressedReader   *bytes.Reader
	uncompressedReader *bytes.Reader
}

var _ io.ReadSeeker = (*DbFileReader)(nil)
var _ appfs.CompressedReader = (*DbFileReader)(nil)

func NewDbFileReader(compressionType string, data []byte) *DbFileReader {
	compressedReader := bytes.NewReader(data)
	return &DbFileReader{compressionType: compressionType, data: data, compressedReader: compressedReader}
}

func (f *DbFileReader) uncompress() error {
	switch f.compressionType {
	case "":
		f.uncompressedReader = f.compressedReader
	case appfs.COMPRESSION_TYPE:
		br := brotli.NewReader(f.compressedReader)
		uncompressed, err := io.ReadAll(br)
		if err != nil {
			return err
		}
		f.uncompressedReader = bytes.NewReader(uncompressed)
	default:
		return fmt.Errorf("unsupported compression type: %s", f.compressionType)
	}
	return nil
}

func (f *DbFileReader) Seek(offset int64, whence int) (int64, error) {
	if f.uncompressedReader == nil {
		if err := f.uncompress(); err != nil {
			return 0, err
		}
	}

	return f.uncompressedReader.Seek(offset, whence)
}

func (f *DbFileReader) Read(dst []byte) (int, error) {
	if f.uncompressedReader == nil {
		if err := f.uncompress(); err != nil {
			return 0, err
		}
	}

	return f.uncompressedReader.Read(dst)
}

func (f *DbFileReader) ReadCompressed() ([]byte, string, error) {
	// Return the raw bytes without consuming compressedReader. The caller can fall back to
	// Read/Seek (http.ServeContent) after this call, which needs the reader to be intact
	return f.data, f.compressionType, nil
}

type DbFileInfo struct {
	name    string
	len     int64
	sha     string
	modTime time.Time
}

var _ fs.FileInfo = (*DbFileInfo)(nil)

func (fi *DbFileInfo) Name() string {
	return fi.name
}

func (fi *DbFileInfo) Size() int64 {
	return fi.len
}
func (fi *DbFileInfo) Mode() fs.FileMode {
	return 0
}
func (fi *DbFileInfo) ModTime() time.Time {
	return fi.modTime
}
func (fi *DbFileInfo) IsDir() bool {
	return false
}
func (fi *DbFileInfo) Sys() any {
	return nil
}

func computeSha(data string) string {
	return appfs.ContentSha([]byte(data))
}

func (d *DbFs) Open(name string) (fs.File, error) {
	fi, ok := d.fileInfo[name]
	if !ok {
		// Check if the spec files has it
		if _, ok = d.specFiles[name]; ok {
			return &DbFile{
				name: name,
				fi: DbFileInfo{
					name:    name,
					len:     int64(len(d.specFiles[name])),
					sha:     computeSha(d.specFiles[name]),
					modTime: time.Time{}},
				reader: NewDbFileReader("", []byte(d.specFiles[name])),
			}, nil
		}
		return nil, fs.ErrNotExist
	}
	fileBytes, compressionType, err := d.fileStore.GetFileBySha(fi.sha)
	if err != nil {
		return nil, err
	}
	return NewDBFile(name, compressionType, fileBytes, fi), nil
}

func (d *DbFs) ReadFile(name string) ([]byte, error) {
	fi, ok := d.fileInfo[name]
	if !ok {
		// Check if the spec files has it
		if _, ok = d.specFiles[name]; ok {
			return []byte(d.specFiles[name]), nil
		}
		return nil, fs.ErrNotExist
	}
	fileBytes, compressionType, err := d.fileStore.GetFileBySha(fi.sha)
	if err != nil {
		return nil, err
	}
	if compressionType != "" {
		if compressionType != appfs.COMPRESSION_TYPE {
			return nil, fmt.Errorf("unsupported compression type: %s", compressionType)
		}
		gz := brotli.NewReader(bytes.NewReader(fileBytes))
		fileBytes, err = io.ReadAll(gz)
		if err != nil {
			return nil, err
		}
	}

	return fileBytes, err

}

func (d *DbFs) Stat(name string) (fs.FileInfo, error) {
	fi, ok := d.fileInfo[name]
	if !ok {
		// Check if the spec files has it
		if _, ok = d.specFiles[name]; ok {
			return &DbFileInfo{name: name,
				len:     int64(len(d.specFiles[name])),
				sha:     computeSha(d.specFiles[name]),
				modTime: time.Time{}}, nil
		}
		return nil, fs.ErrNotExist
	}
	return &fi, nil
}

func (d *DbFs) StatNoSpec(name string) (fs.FileInfo, error) {
	fi, ok := d.fileInfo[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return &fi, nil
}

func (d *DbFs) Glob(pattern string) (matches []string, err error) {
	matchedFiles := []string{}
	for name := range d.fileInfo {
		if matched, _ := path.Match(pattern, name); matched {
			matchedFiles = append(matchedFiles, name)
		}
	}

	return matchedFiles, nil
}

func (d *DbFs) StaticFiles() []string {
	staticFiles := []string{}
	for name := range d.fileInfo {
		if strings.HasPrefix(name, "static/") || strings.HasPrefix(name, "static_root/") {
			staticFiles = append(staticFiles, name)
		}
	}
	return staticFiles
}

// FileHash returns a hash of the file names and their corresponding sha256
// hashes (see appfs.SourceFileHash)
func (d *DbFs) FileHash(excludeGlob []string) (string, error) {
	files := make(map[string]string, len(d.fileInfo))
	for name, info := range d.fileInfo {
		files[name] = info.sha
	}
	return appfs.SourceFileHash(files, d.specFiles, excludeGlob)
}

func (d *DbFs) CreateTempSourceDir() (string, error) {
	return appfs.WriteSourceTempDir(d.specFiles, func(writeFile func(name string, data []byte) error) (map[string]bool, error) {
		written := make(map[string]bool, len(d.fileInfo))
		for name := range d.fileInfo {
			fileBytes, err := d.ReadFile(name)
			if err != nil {
				return nil, err
			}
			if err := writeFile(name, fileBytes); err != nil {
				return nil, err
			}
			written[name] = true
		}
		return written, nil
	})
}

func (d *DbFs) Reset() {
	d.fileStore.Reset()
}
