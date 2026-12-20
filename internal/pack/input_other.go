//go:build !linux

package pack

import (
	"errors"
	"os"
)

func tryReflinkInput(_, _ *os.File) (bool, error) {
	return false, nil
}

func verifyOwnedDirUID(_ os.FileInfo) error {
	return errors.New("owned variant directory verification is only supported on linux")
}
