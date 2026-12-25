// Package eval implements self-serve ROI evaluation comparing microarchitecture variants
// across Format v2, Format v3, and Format v3 --prune-redundant containers.
package eval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	binPlaceholder = "{bin}"
	msPerSecond    = 1000.0
	halfDivisor    = 2.0
	medianDivisor  = 2
)

// CommandRunner executes a single binary invocation and returns its wall-clock elapsed duration.
type CommandRunner interface {
	Run(ctx context.Context, bin string, args []string, env []string) (time.Duration, error)
}

type execCommandRunner struct {
	timeout time.Duration
}

func (r execCommandRunner) Run(ctx context.Context, bin string, args []string, env []string) (time.Duration, error) {
	runCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	// #nosec G204 -- caller explicitly configures the evaluated binary and command template without a shell.
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stdout = nil
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return elapsed, fmt.Errorf("executing %s: %w (stderr: %s)", bin, err, msg)
		}
		return elapsed, fmt.Errorf("executing %s: %w", bin, err)
	}
	return elapsed, nil
}

// SplitCommandTemplate tokenizes a POSIX-style command template without invoking a shell,
// supporting single quotes, double quotes, and backslash escapes, and requires at least one {bin} token.
func SplitCommandTemplate(tmpl string) ([]string, error) {
	var (
		tokens   []string
		cur      strings.Builder
		inToken  bool
		inSingle bool
		inDouble bool
		escaped  bool
	)

	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}

	for i := range len(tmpl) {
		ch := tmpl[i]
		switch {
		case escaped:
			cur.WriteByte(ch)
			inToken = true
			escaped = false
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		case inDouble:
			switch ch {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(ch)
			}
		case ch == '\\':
			escaped = true
			inToken = true
		case ch == '\'':
			inSingle = true
			inToken = true
		case ch == '"':
			inDouble = true
			inToken = true
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			flush()
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}

	if escaped {
		return nil, errors.New("bench-cmd ends with a trailing backslash escape")
	}
	if inSingle || inDouble {
		return nil, errors.New("bench-cmd contains an unterminated quote")
	}
	flush()

	if len(tokens) == 0 {
		return nil, errors.New("bench-cmd must not be empty")
	}
	if !slices.ContainsFunc(tokens, func(tok string) bool { return strings.Contains(tok, binPlaceholder) }) {
		return nil, fmt.Errorf("bench-cmd must include %s placeholder", binPlaceholder)
	}
	return tokens, nil
}

// ExpandCommandTemplate substitutes {bin} across parsed command tokens without invoking a shell.
func ExpandCommandTemplate(tokens []string, binPath string) (string, []string) {
	expanded := make([]string, len(tokens))
	for i, tok := range tokens {
		expanded[i] = strings.ReplaceAll(tok, binPlaceholder, binPath)
	}
	return expanded[0], expanded[1:]
}

func overrideEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, _ := strings.Cut(entry, "=")
		if _, replace := overrides[k]; replace {
			continue
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func baseEvalEnv() []string {
	return overrideEnv(os.Environ(), map[string]string{
		"MICROFAT_LOG":   "",
		"MICROFAT_DEBUG": "0",
	})
}

func computeTimingStats(durations []time.Duration) (medianMs, minMs, maxMs float64) {
	if len(durations) == 0 {
		return 0, 0, 0
	}
	sorted := make([]float64, len(durations))
	for i, d := range durations {
		sorted[i] = float64(d) / float64(time.Millisecond)
	}
	slices.Sort(sorted)
	minMs = sorted[0]
	maxMs = sorted[len(sorted)-1]
	mid := len(sorted) / medianDivisor
	if len(sorted)%medianDivisor == 1 {
		medianMs = sorted[mid]
	} else {
		medianMs = (sorted[mid-1] + sorted[mid]) / halfDivisor
	}
	return medianMs, minMs, maxMs
}
