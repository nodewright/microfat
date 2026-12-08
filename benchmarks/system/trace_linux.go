//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/benchmarks/schema"
	"golang.org/x/sys/unix"
)

const (
	traceInterval     = time.Millisecond
	traceDuration     = 2 * time.Second
	traceSettleWindow = 50 * time.Millisecond
)

// TraceExec is a separate diagnostic pass; ptrace-disturbed timing never enters performance trials.
func TraceExec(ctx context.Context, spec process.Spec) ExecDiagnostic {
	return TraceExecUntil(ctx, spec, 0)
}

// TraceExecUntil traces exec transitions like TraceExec and stops cleanly once expectedExecEvents
// have been observed plus a brief post-exec settling window, keeping traceDuration as the upper-bound safety timeout.
func TraceExecUntil(ctx context.Context, spec process.Spec, expectedExecEvents int) ExecDiagnostic {
	result := ExecDiagnostic{Status: "unavailable", Qualification: "ptrace diagnostic only; sampled maxima can miss peaks; " +
		"exec-event RSS is cumulative through that boundary, not an allocation attribution or a difference of peaks"}
	ctx, cancel := context.WithTimeout(ctx, traceDuration)
	defer cancel()
	// Linux tracer relationship belongs to a specific OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(spec.Path, spec.Args...) // #nosec G204 -- approved benchmark artifact, diagnostic execution.
	cmd.Env, cmd.Dir = spec.Env, spec.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, Setpgid: true}
	// Child inherits /dev/null streams, so no pipe readers or unbounded log buffers are created.
	if err := cmd.Start(); err != nil {
		result.Reason = err.Error()
		return result
	}
	pid := cmd.Process.Pid
	defer func() { _ = cmd.Process.Release() }()
	start := time.Now()
	return observeTraceUntil(ctx, pid, start, result,
		traceCalls{unix.Wait4, unix.PtraceSetOptions, unix.PtraceCont, unix.Kill}, expectedExecEvents)
}

// Syscalls are injected at this boundary for deterministic permission, disappearance and cleanup tests.
type traceCalls struct {
	wait    func(int, *unix.WaitStatus, int, *unix.Rusage) (int, error)
	options func(int, int) error
	resume  func(int, int) error
	kill    func(int, unix.Signal) error
}

func observeTrace(ctx context.Context, pid int, start time.Time, result ExecDiagnostic, calls traceCalls) ExecDiagnostic {
	return observeTraceUntil(ctx, pid, start, result, calls, 0)
}

func observeTraceUntil(
	ctx context.Context, pid int, start time.Time, result ExecDiagnostic, calls traceCalls, expectedExecEvents int,
) ExecDiagnostic {
	var status unix.WaitStatus
	var usage unix.Rusage
	for {
		_, err := calls.wait(pid, &status, 0, &usage)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			result.Reason = err.Error()
			if !errors.Is(err, unix.ECHILD) {
				terminateTracedChild(pid, &result, calls)
			}
			return result
		}
		break
	}
	if !status.Stopped() {
		result.Reason = "ptrace child did not stop at executable entry"
		return result
	}
	if err := calls.options(pid, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_EXITKILL); err != nil {
		result.Reason = err.Error()
		terminateTracedChild(pid, &result, calls)
		return result
	}
	result.Events = append(result.Events, execEvent(pid, start, usage))
	if err := calls.resume(pid, 0); err != nil {
		result.Reason = err.Error()
		terminateTracedChild(pid, &result, calls)
		return result
	}
	return traceLoop(ctx, pid, start, result, calls, expectedExecEvents)
}

func execEvent(pid int, start time.Time, usage unix.Rusage) ExecEvent {
	executable, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		executable = "unavailable"
	}
	var peak *int64
	if usage.Maxrss > 0 {
		value := usage.Maxrss * kibibyte
		peak = &value
	}
	return ExecEvent{ElapsedNS: time.Since(start).Nanoseconds(), Executable: executable, PeakRSSBytes: peak}
}

func reapTracedChild(pid int, calls traceCalls) error {
	const maxStopRetries = 8
	var status unix.WaitStatus
	if calls.kill != nil {
		_ = calls.kill(-pid, unix.SIGKILL)
		_ = calls.kill(pid, unix.SIGKILL)
	}
	stopRetries := 0
	for {
		waited, waitErr := calls.wait(pid, &status, 0, nil)
		if waitErr != nil {
			if errors.Is(waitErr, unix.EINTR) {
				continue
			}
			if errors.Is(waitErr, unix.ECHILD) {
				return nil
			}
			return waitErr
		}
		if waited == 0 || !status.Stopped() {
			return nil
		}
		stopRetries++
		if stopRetries > maxStopRetries {
			return errors.New("traced child remained stopped after SIGKILL")
		}
		if calls.resume == nil {
			return errors.New("traced child stopped with no ptrace resume callback")
		}
		if err := calls.resume(pid, int(unix.SIGKILL)); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
}

func terminateTracedChild(pid int, result *ExecDiagnostic, calls traceCalls) {
	if err := reapTracedChild(pid, calls); err != nil && result.Reason == "" {
		result.Reason = err.Error()
	}
}

func traceLoop(
	ctx context.Context, pid int, start time.Time, result ExecDiagnostic, calls traceCalls, expectedExecEvents int,
) ExecDiagnostic {
	ticker := time.NewTicker(traceInterval)
	defer ticker.Stop()
	result.Status = "observed"
	var settleDeadline time.Time
	for {
		var status unix.WaitStatus
		var usage unix.Rusage
		waited, err := calls.wait(pid, &status, unix.WNOHANG, &usage)
		if err != nil {
			result.Status, result.Reason = "unavailable", err.Error()
			if !errors.Is(err, unix.ECHILD) {
				terminateTracedChild(pid, &result, calls)
			}
			return result
		}
		if waited == pid {
			if status.Exited() || status.Signaled() {
				if status.Signaled() || status.ExitStatus() != 0 {
					result.Status, result.Reason = "failed", "diagnostic child exited unsuccessfully"
				}
				return result
			}
			if status.Stopped() {
				signal := int(status.StopSignal())
				if status.TrapCause() == unix.PTRACE_EVENT_EXEC {
					result.Events = append(result.Events, execEvent(pid, start, usage))
					signal = 0
				} else if status.StopSignal() == unix.SIGTRAP {
					signal = 0
				}
				if err := calls.resume(pid, signal); err != nil {
					result.Status, result.Reason = "unavailable", err.Error()
					terminateTracedChild(pid, &result, calls)
					return result
				}
			}
		}
		if expectedExecEvents > 0 && len(result.Events) >= expectedExecEvents && settleDeadline.IsZero() {
			settleDeadline = time.Now().Add(traceSettleWindow)
		}
		phase := "exec-stage-" + strconv.Itoa(len(result.Events))
		result.Samples = append(result.Samples, schema.ResourceSample{ElapsedNS: time.Since(start).Nanoseconds(), Phase: phase,
			Metrics: ReadProcess("/proc", pid, phase)})
		if !settleDeadline.IsZero() && !time.Now().Before(settleDeadline) {
			terminateTracedChild(pid, &result, calls)
			return result
		}
		select {
		case <-ctx.Done():
			terminateTracedChild(pid, &result, calls)
			return result
		case <-ticker.C:
		}
	}
}
