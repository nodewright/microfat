package runtimeinfo_test

import (
	"fmt"

	"github.com/nodewright/microfat/runtimeinfo"
)

func ExampleRead() {
	snapshot := runtimeinfo.Read()
	if snapshot.Launcher.SelectedVariant.Status == runtimeinfo.StatusPresent {
		fmt.Printf("launcher variant hint: %s\n", snapshot.Launcher.SelectedVariant.Value)
	}
	if snapshot.Observed.GOMAXPROCS.Status == runtimeinfo.StatusPresent {
		fmt.Printf("observed GOMAXPROCS: %d\n", snapshot.Observed.GOMAXPROCS.Value)
	}
	if verified, err := runtimeinfo.ResolveVerifiedExecutable(); err == nil {
		fmt.Printf("verified outer executable: %s (%s)\n", verified.Path, verified.Origin)
	}
}

func ExampleCleanChildEnv() {
	env := []string{
		"PATH=/usr/bin",
		"MICROFAT_ORIGINAL_EXE=/usr/local/bin/my-daemon",
		"MICROFAT_DISPATCH_MODE=memfd",
		"MICROFAT_EXEC_MODE=cache",
		"MICROFAT_CGROUP_GOMEMLIMIT=173895680B",
		"GOMEMLIMIT=173895680B",
	}

	cleaned := runtimeinfo.CleanChildEnv(env)
	fmt.Println("default:", cleaned)

	stripped := runtimeinfo.CleanChildEnvWithOptions(env, runtimeinfo.CleanChildEnvOptions{
		StripAutoTunedGoEnv: true,
	})
	fmt.Println("strip-autotuned:", stripped)
	// Output:
	// default: [PATH=/usr/bin MICROFAT_EXEC_MODE=cache GOMEMLIMIT=173895680B]
	// strip-autotuned: [PATH=/usr/bin MICROFAT_EXEC_MODE=cache]
}
