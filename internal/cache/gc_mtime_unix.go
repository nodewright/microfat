//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package cache

import "golang.org/x/sys/unix"

func statMtimeUnixNano(st *unix.Stat_t) int64 {
	return st.Mtim.Nano()
}
