// reporter exposes runtimeinfo from a native or packed process to black-box tests.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/nodewright/microfat/runtimeinfo"
)

const unsetGCPercent = -2

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	flags := flag.NewFlagSet("runtimeinfo-reporter", flag.ContinueOnError)
	var environment []string
	flags.Func("set-env", "change KEY=VALUE after runtime startup (repeatable)", func(value string) error {
		environment = append(environment, value)
		return nil
	})
	memoryLimit := flags.Int64("memory-limit", -1, "set the running Go memory limit in bytes")
	maxProcs := flags.Int("maxprocs", 0, "set the running Go scheduler parallelism")
	gcPercent := flags.Int("gc-percent", unsetGCPercent, "set the Go GC percentage (-1 disables its percentage trigger)")
	resolveExe := flags.Bool("resolve-executable", false, "resolve and print verified outer executable status")
	dumpEnv := flags.Bool("dump-env", false, "print process environment entries as JSON")
	snapshot := flags.Bool("snapshot", false, "print runtimeinfo snapshot as JSON")
	spawnChild := flags.String("spawn-child", "", "spawn a native child reporter with inherited or cleaned environment")
	cleanChildEnv := flags.Bool("clean-child-env", false, "strip internal MICROFAT_* telemetry via runtimeinfo.CleanChildEnv")
	stripAutoTunedGoEnv := flags.Bool("strip-autotuned-go-env", false,
		"with -clean-child-env, strip launcher-matched GOMEMLIMIT/GOMAXPROCS/GOGC")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	for _, value := range environment {
		key, raw, found := strings.Cut(value, "=")
		if !found {
			return fmt.Errorf("set-env requires KEY=VALUE, got %q", value)
		}
		if err := os.Setenv(key, raw); err != nil {
			return err
		}
	}
	if (*cleanChildEnv || *stripAutoTunedGoEnv) && *spawnChild == "" {
		return errors.New("-clean-child-env and -strip-autotuned-go-env require -spawn-child")
	}
	if *spawnChild != "" {
		childArgs := flags.Args()
		if len(childArgs) == 0 {
			childArgs = []string{"-resolve-executable"}
		}
		// #nosec G204 -- test fixture spawns test-supplied reporter path
		cmd := exec.Command(*spawnChild, childArgs...)
		if *cleanChildEnv || *stripAutoTunedGoEnv {
			cmd.Env = runtimeinfo.CleanChildEnvWithOptions(os.Environ(), runtimeinfo.CleanChildEnvOptions{
				StripAutoTunedGoEnv: *stripAutoTunedGoEnv,
			})
		}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if *resolveExe {
		resolved, err := runtimeinfo.ResolveVerifiedExecutable()
		resp := struct {
			Verified runtimeinfo.VerifiedExecutable `json:"verified"`
			Error    string                         `json:"error,omitempty"`
		}{Verified: resolved}
		if err != nil {
			resp.Error = err.Error()
		}
		return json.NewEncoder(os.Stdout).Encode(resp)
	}
	if *dumpEnv {
		return json.NewEncoder(os.Stdout).Encode(os.Environ())
	}
	if *memoryLimit >= 0 {
		debug.SetMemoryLimit(*memoryLimit)
	}
	if *maxProcs > 0 {
		runtime.GOMAXPROCS(*maxProcs)
	}
	if *gcPercent != unsetGCPercent {
		debug.SetGCPercent(*gcPercent)
	}
	if *snapshot {
		return json.NewEncoder(os.Stdout).Encode(runtimeinfo.Read())
	}
	return json.NewEncoder(os.Stdout).Encode(runtimeinfo.Read())
}
