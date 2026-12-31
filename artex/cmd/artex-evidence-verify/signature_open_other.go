//go:build !unix

package main

import (
	"errors"
	"os"
)

func openSignatureFile(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	return os.Open(path)
}
