//go:build linux

package cache

import (
	"github.com/nodewright/microfat/internal/format"
	"golang.org/x/sys/unix"
)

var fstatfsGCFunc = unix.Fstatfs

func probeMountExec(fd int) string {
	var statfs unix.Statfs_t
	if err := fstatfsGCFunc(fd, &statfs); err != nil {
		return format.MountExecUnknown
	}
	if statfs.Flags&unix.ST_NOEXEC != 0 {
		return format.MountExecNoExec
	}
	return format.MountExecExec
}
