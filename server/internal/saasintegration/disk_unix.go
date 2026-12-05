//go:build unix

package saasintegration

import "golang.org/x/sys/unix"

func AvailableDisk(path string) *uint64 {
	var stat unix.Statfs_t
	if unix.Statfs(path, &stat) != nil || stat.Bsize <= 0 {
		return nil
	}
	free := uint64(stat.Bavail)
	if free > ^uint64(0)/uint64(stat.Bsize) {
		return nil
	}
	available := free * uint64(stat.Bsize)
	return &available
}
