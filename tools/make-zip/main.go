// Command make-zip writes a deterministic zip archive from a directory.
//
// It exists so that make release never depends on an external zip binary that
// may not be installed on a minimal runner. Every entry is written in sorted
// order with a fixed UTC modification time and deterministic permissions:
// 0755 for .exe files and 0644 for everything else.
package main

import (
	"archive/zip"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func main() {
	out := flag.String("out", "", "path of the zip archive to write")
	epoch := flag.Int64("epoch", 0, "unix timestamp used as every entry's modification time")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: make-zip -out <archive.zip> [-epoch <unix>] <directory>\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *out == "" || flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := writeArchive(*out, *epoch, flag.Arg(0)); err != nil {
		fmt.Fprintf(os.Stderr, "make-zip: %v\n", err)
		os.Exit(1)
	}
}

func writeArchive(outPath string, epoch int64, root string) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", root)
	}
	prefix := filepath.Base(filepath.Clean(root))
	files := []string{}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	file, err := os.Create(outPath)
	if err != nil {
		return err
	}
	writer := zip.NewWriter(file)
	stamp := time.Unix(epoch, 0).UTC()
	for _, path := range files {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			file.Close()
			return err
		}
		name := prefix + "/" + filepath.ToSlash(rel)
		header := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: stamp,
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(strings.ToLower(name), ".exe") {
			mode = 0o755
		}
		header.SetMode(mode)
		entry, err := writer.CreateHeader(header)
		if err != nil {
			file.Close()
			return err
		}
		source, err := os.Open(path)
		if err != nil {
			file.Close()
			return err
		}
		_, copyErr := io.Copy(entry, source)
		closeErr := source.Close()
		if copyErr != nil {
			file.Close()
			return copyErr
		}
		if closeErr != nil {
			file.Close()
			return closeErr
		}
	}
	if err := writer.Close(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
