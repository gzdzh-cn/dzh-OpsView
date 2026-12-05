//go:build !unix

package saasintegration

import (
	"errors"
	"os"
)

func lockReleaseInbox(*os.File) error {
	return errors.New("private release inbox is unsupported on this OS")
}

func sharedBlob(os.FileInfo) bool { return true }
