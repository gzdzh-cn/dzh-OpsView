//go:build !unix

package saasintegration

func AvailableDisk(string) *uint64 { return nil }
