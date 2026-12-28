//go:build unix

package eval

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigureCommandProcessGroup_CancelLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("nil_process", func(t *testing.T) {
		t.Parallel()
		cmd := exec.CommandContext(t.Context(), "true")
		configureCommandProcessGroup(cmd)
		require.NoError(t, cmd.Cancel())
	})

	t.Run("reaped_via_wait", func(t *testing.T) {
		t.Parallel()
		cmd := exec.CommandContext(t.Context(), "true")
		configureCommandProcessGroup(cmd)
		require.NoError(t, cmd.Start())
		require.NoError(t, cmd.Wait())

		err := cmd.Cancel()
		require.ErrorIs(t, err, os.ErrProcessDone)
	})

	t.Run("reaped_via_wait4_esrch", func(t *testing.T) {
		t.Parallel()
		cmd := exec.CommandContext(context.Background(), "true")
		configureCommandProcessGroup(cmd)
		require.NoError(t, cmd.Start())
		defer func() { _ = cmd.Process.Release() }()

		var ws syscall.WaitStatus
		for {
			_, err := syscall.Wait4(cmd.Process.Pid, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			require.NoError(t, err)
			break
		}

		err := cmd.Cancel()
		require.ErrorIs(t, err, os.ErrProcessDone)
	})

	t.Run("released_or_nonpositive_pid", func(t *testing.T) {
		t.Parallel()
		cmd := exec.CommandContext(context.Background(), "true")
		configureCommandProcessGroup(cmd)
		require.NoError(t, cmd.Start())

		var ws syscall.WaitStatus
		for {
			_, err := syscall.Wait4(cmd.Process.Pid, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			require.NoError(t, err)
			break
		}
		require.NoError(t, cmd.Process.Release())
		require.LessOrEqual(t, cmd.Process.Pid, 0)
		require.ErrorIs(t, cmd.Cancel(), os.ErrProcessDone)

		zeroCmd := &exec.Cmd{Process: &os.Process{Pid: 0}}
		configureCommandProcessGroup(zeroCmd)
		require.ErrorIs(t, zeroCmd.Cancel(), os.ErrProcessDone)
	})

	t.Run("pgid_esrch_falls_back_to_process_kill", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		src := filepath.Join(dir, "main.go")
		bin := filepath.Join(dir, "repgid")
		program := `package main
import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
)
func main() {
	pgid, err := strconv.Atoi(os.Args[1])
	if err != nil {
		os.Exit(2)
	}
	if err := syscall.Setpgid(0, pgid); err != nil {
		os.Exit(3)
	}
	fmt.Println("ready")
	time.Sleep(10 * time.Second)
}
`
		const srcMode = 0o600
		require.NoError(t, os.WriteFile(src, []byte(program), srcMode))
		build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", bin, src)
		out, err := build.CombinedOutput()
		require.NoError(t, err, "%s", out)

		parentPGID := syscall.Getpgrp()
		cmd := exec.CommandContext(t.Context(), bin, strconv.Itoa(parentPGID))
		configureCommandProcessGroup(cmd)
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())

		line, err := bufio.NewReader(stdout).ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "ready", strings.TrimSpace(line))

		require.NoError(t, cmd.Cancel())
		err = cmd.Wait()
		require.Error(t, err)
	})

	t.Run("fallback_kill_process_done_and_esrch", func(t *testing.T) {
		t.Parallel()
		proc := &os.Process{Pid: 424242}
		noopProbe := func(*os.Process) error { return nil }
		esrchGroup := func(int) error { return syscall.ESRCH }

		err := cancelProcessGroup(proc, noopProbe, esrchGroup, func(*os.Process) error { return syscall.ESRCH })
		require.ErrorIs(t, err, os.ErrProcessDone)

		err = cancelProcessGroup(proc, noopProbe, esrchGroup, func(*os.Process) error { return os.ErrProcessDone })
		require.ErrorIs(t, err, os.ErrProcessDone)

		err = cancelProcessGroup(proc, noopProbe, esrchGroup, func(*os.Process) error { return syscall.EPERM })
		require.ErrorIs(t, err, syscall.EPERM)
	})
}
