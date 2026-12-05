//go:build unix

package saasintegration

import (
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

func lockReleaseInbox(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

func sharedBlob(st os.FileInfo) bool {
	stat, ok := st.Sys().(*syscall.Stat_t)
	return !ok || stat.Nlink > 1
}
