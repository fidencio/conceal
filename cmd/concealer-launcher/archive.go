// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

func writeFile(path string, write func(*os.File) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	return errors.Join(write(file), file.Close())
}

func buildInitramfs(output, base string, files []archiveFile) error {
	source, err := os.Open(base)
	if err != nil {
		return err
	}
	defer source.Close()
	return writeFile(output, func(file *os.File) error {
		size, err := io.Copy(file, source)
		if err != nil {
			return err
		}
		if _, err := file.Write(make([]byte, -size&3)); err != nil {
			return err
		}
		return writeArchive(file, files)
	})
}

func writeArchive(output io.Writer, files []archiveFile) error {
	entries := slices.Clone(files)
	slices.SortFunc(entries, func(a, b archiveFile) int { return strings.Compare(a.path, b.path) })
	for i, entry := range append(entries, archiveFile{path: "TRAILER!!!"}) {
		mode, links := 0100644, 1
		switch {
		case entry.dir:
			mode, links = 0040755, 2
		case entry.path == "TRAILER!!!":
			mode = 0
		}
		name := entry.path + "\x00"
		header := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			i+1, mode, 0, 0, links, 0, len(entry.data), 0, 0, 0, 0, len(name), 0)
		if _, err := io.WriteString(output, header+name+strings.Repeat("\x00", -(len(header)+len(name))&3)+
			entry.data+strings.Repeat("\x00", -len(entry.data)&3)); err != nil {
			return err
		}
	}
	return nil
}
