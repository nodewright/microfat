//go:build linux

package system

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTraceFaultBoundaries(t *testing.T) {
	t.Parallel()
	stopped := unix.WaitStatus(int(unix.SIGTRAP)<<8 | 0x7f)
	for _, name := range []string{"initial wait", "initial exit", "options", "resume", "wait disappeared", "wait failure",
		"continued failure", "nonzero exit", "signal"} {
		t.Run(name, func(t *testing.T) {
			waits, resumes, kills := 0, 0, 0
			calls := traceCalls{
				wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
					waits++
					if kills > 0 {
						*status = unix.WaitStatus(unix.SIGKILL)
						return pid, nil
					}
					*status = stopped
					if name == "initial wait" && waits == 1 || name == "wait failure" && waits == 2 {
						return 0, errors.New("injected wait error")
					}
					if name == "wait disappeared" && waits == 2 {
						return 0, unix.ECHILD
					}
					if name == "initial exit" {
						*status = 0
					}
					if name == "nonzero exit" && waits == 2 {
						*status = 1 << 8
					}
					if name == "signal" && waits == 2 {
						*status = unix.WaitStatus(unix.SIGKILL)
					}
					return pid, nil
				},
				options: func(int, int) error {
					if name == "options" {
						return errors.New("ptrace denied")
					}
					return nil
				},
				resume: func(int, int) error {
					resumes++
					if name == "resume" || name == "continued failure" && resumes == 2 {
						return errors.New("resume failed")
					}
					return nil
				},
				kill: func(int, unix.Signal) error { kills++; return nil },
			}
			result := observeTrace(context.Background(), 2147483647, time.Now(), ExecDiagnostic{Status: "unavailable"}, calls)
			assert.NotEqual(t, "observed", result.Status)
			assert.NotEmpty(t, result.Reason)
			if name == "initial wait" || name == "options" || name == "resume" || name == "continued failure" || name == "wait failure" {
				assert.Positive(t, kills)
			}
		})
	}
}

func TestExecBoundaryDiagnostic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := TraceExec(ctx, process.Spec{Path: "/bin/sh", Args: []string{"-c", "exec /bin/true"}})
	if result.Status == "unavailable" {
		t.Skipf("ptrace unavailable: %s", result.Reason)
	}
	assert.Equal(t, "observed", result.Status)
	require.GreaterOrEqual(t, len(result.Events), 2)
	assert.Contains(t, result.Qualification, "diagnostic only")
	result = TraceExec(ctx, process.Spec{Path: missingExecutable})
	assert.Equal(t, "unavailable", result.Status)
	short, stop := context.WithTimeout(context.Background(), traceInterval)
	defer stop()
	result = TraceExec(short, process.Spec{Path: "/bin/sleep", Args: []string{"1"}})
	assert.NotEmpty(t, result.Events)
}

func TestTraceExecUntilStopsEarlyOnExpectedExecChain(t *testing.T) {
	t.Parallel()
	const (
		expectedTwoEvents = 2
		earlyStopCeiling  = time.Second
	)
	execStop := unix.WaitStatus((unix.PTRACE_EVENT_EXEC << 16) | (int(unix.SIGTRAP) << 8) | 0x7f)
	stopped := unix.WaitStatus(int(unix.SIGTRAP)<<8 | 0x7f)
	waits, kills := 0, 0
	calls := traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			waits++
			switch waits {
			case 1:
				*status = stopped
				return pid, nil
			case 2:
				*status = execStop
				return pid, nil
			default:
				return 0, nil
			}
		},
		options: func(int, int) error { return nil },
		resume:  func(int, int) error { return nil },
		kill:    func(int, unix.Signal) error { kills++; return nil },
	}
	start := time.Now()
	result := observeTraceUntil(context.Background(), 2147483647, start,
		ExecDiagnostic{Status: "unavailable"}, calls, expectedTwoEvents)
	elapsed := time.Since(start)
	assert.Equal(t, "observed", result.Status)
	assert.Len(t, result.Events, expectedTwoEvents)
	assert.NotEmpty(t, result.Samples)
	assert.Positive(t, kills)
	assert.Less(t, elapsed, earlyStopCeiling)

	liveStart := time.Now()
	live := TraceExecUntil(context.Background(), process.Spec{Path: "/bin/sh", Args: []string{"-c", "exec /bin/sleep 5"}}, expectedTwoEvents)
	liveElapsed := time.Since(liveStart)
	if live.Status == "unavailable" {
		t.Skipf("ptrace unavailable: %s", live.Reason)
	}
	assert.Equal(t, "observed", live.Status)
	assert.GreaterOrEqual(t, len(live.Events), expectedTwoEvents)
	assert.NotEmpty(t, live.Samples)
	assert.Less(t, liveElapsed, earlyStopCeiling, "TraceExecUntil should terminate soon after expected exec chain instead of full 2s")
}

func TestTerminateTracedChildHandlesEINTRAndPtraceStop(t *testing.T) {
	t.Parallel()

	const testStatusObserved = "observed"
	stopped := unix.WaitStatus(int(unix.SIGTRAP)<<8 | 0x7f)
	waits, resumes := 0, 0
	var killedPIDs []int
	calls := traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			waits++
			switch waits {
			case 1:
				return 0, unix.EINTR
			case 2:
				*status = stopped
				return pid, nil
			default:
				*status = unix.WaitStatus(unix.SIGKILL)
				return pid, nil
			}
		},
		resume: func(_ int, sig int) error {
			resumes++
			assert.Equal(t, int(unix.SIGKILL), sig)
			return nil
		},
		kill: func(target int, sig unix.Signal) error {
			killedPIDs = append(killedPIDs, target)
			assert.Equal(t, unix.SIGKILL, sig)
			return nil
		},
	}
	res := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &res, calls)
	assert.Equal(t, []int{-4242, 4242}, killedPIDs, "SIGKILL must target both process group and direct pid for setsid/setpgid children")
	assert.Equal(t, 1, resumes)
	assert.Equal(t, 3, waits)
	assert.Empty(t, res.Reason)

	// Nil resume callback on stopped child fails cleanly without nil-pointer panic.
	nilResumeRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &nilResumeRes, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			*status = stopped
			return pid, nil
		},
	})
	assert.Contains(t, nilResumeRes.Reason, "no ptrace resume callback")

	// observeTraceUntil retries unix.EINTR on initial wait4 cleanly.
	eintrInitWaits := 0
	eintrInitRes := observeTraceUntil(context.Background(), 4242, time.Now(), ExecDiagnostic{Status: controlUnavailable}, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			eintrInitWaits++
			if eintrInitWaits == 1 {
				return 0, unix.EINTR
			}
			*status = 0 // exited cleanly before attach
			return pid, nil
		},
	}, 0)
	assert.Equal(t, 2, eintrInitWaits)
	assert.Contains(t, eintrInitRes.Reason, "did not stop")

	// Non-ECHILD wait error is recorded cleanly without hanging.
	errRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &errRes, traceCalls{
		wait: func(int, *unix.WaitStatus, int, *unix.Rusage) (int, error) { return 0, unix.EINVAL },
		kill: func(int, unix.Signal) error { return nil },
	})
	assert.Contains(t, errRes.Reason, unix.EINVAL.Error())

	// Non-ESRCH resume error while unwinding a ptrace stop is recorded cleanly without looping.
	resumeErrRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &resumeErrRes, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			*status = stopped
			return pid, nil
		},
		resume: func(int, int) error { return unix.EPERM },
		kill:   func(int, unix.Signal) error { return nil },
	})
	assert.Contains(t, resumeErrRes.Reason, unix.EPERM.Error())

	// Error-path cleanup reuses reapTracedChild (handling EINTR + ptrace stop) without clobbering original Reason.
	cleanupWaits, cleanupResumes := 0, 0
	optErrRes := observeTraceUntil(context.Background(), 4242, time.Now(), ExecDiagnostic{Status: controlUnavailable}, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			cleanupWaits++
			switch cleanupWaits {
			case 1:
				*status = stopped
				return pid, nil
			case 2:
				return 0, unix.EINTR
			case 3:
				*status = stopped
				return pid, nil
			default:
				*status = unix.WaitStatus(unix.SIGKILL)
				return pid, nil
			}
		},
		options: func(int, int) error { return unix.EPERM },
		resume: func(_ int, sig int) error {
			cleanupResumes++
			assert.Equal(t, int(unix.SIGKILL), sig)
			return nil
		},
		kill: func(int, unix.Signal) error { return nil },
	}, 0)
	assert.Equal(t, unix.EPERM.Error(), optErrRes.Reason)
	assert.Equal(t, 4, cleanupWaits)
	assert.Equal(t, 1, cleanupResumes)

	// Pathological child that stays stopped forever after SIGKILL hits the bounded stop retry cap.
	stuckRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &stuckRes, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			*status = stopped
			return pid, nil
		},
		resume: func(int, int) error { return nil },
		kill:   func(int, unix.Signal) error { return nil },
	})
	assert.Contains(t, stuckRes.Reason, "remained stopped")

	// When PTRACE_CONT returns ESRCH because the child already died from SIGKILL, reapTracedChild
	// must continue looping so the follow-up wait4 reaps the zombie instead of leaking it.
	esrchWaits, esrchResumes := 0, 0
	esrchRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &esrchRes, traceCalls{
		wait: func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			esrchWaits++
			if esrchWaits == 1 {
				*status = stopped
				return pid, nil
			}
			*status = unix.WaitStatus(unix.SIGKILL)
			return pid, nil
		},
		resume: func(int, int) error {
			esrchResumes++
			return unix.ESRCH
		},
		kill: func(int, unix.Signal) error { return nil },
	})
	assert.Equal(t, 2, esrchWaits)
	assert.Equal(t, 1, esrchResumes)
	assert.Empty(t, esrchRes.Reason)

	// ECHILD during reap indicates already reaped and succeeds cleanly.
	echildRes := ExecDiagnostic{Status: testStatusObserved}
	terminateTracedChild(4242, &echildRes, traceCalls{
		wait: func(int, *unix.WaitStatus, int, *unix.Rusage) (int, error) { return 0, unix.ECHILD },
		kill: func(int, unix.Signal) error { return nil },
	})
	assert.Empty(t, echildRes.Reason)
}
