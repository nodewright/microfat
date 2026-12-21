//go:build !linux && (unix || darwin || freebsd || openbsd || netbsd)

package cache

import "github.com/nodewright/microfat/internal/format"

func probeMountExec(_ int) string {
	return format.MountExecUnknown
}
