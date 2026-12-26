//go:build !unix

package eval

import "os/exec"

func configureCommandProcessGroup(_ *exec.Cmd) {}
