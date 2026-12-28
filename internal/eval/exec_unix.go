//go:build unix

package eval

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureCommandProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return cancelProcessGroup(
			cmd.Process,
			func(p *os.Process) error { return p.Signal(syscall.Signal(0)) },
			func(pid int) error { return syscall.Kill(-pid, syscall.SIGKILL) },
			func(p *os.Process) error { return p.Kill() },
		)
	}
}

func cancelProcessGroup(
	proc *os.Process,
	probe func(*os.Process) error,
	killGroup func(int) error,
	killProc func(*os.Process) error,
) error {
	if proc == nil {
		return nil
	}
	pid := proc.Pid
	if pid <= 0 {
		return os.ErrProcessDone
	}
	if err := probe(proc); errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	if err := killGroup(pid); !errors.Is(err, syscall.ESRCH) {
		return err
	}
	err := killProc(proc)
	if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}
