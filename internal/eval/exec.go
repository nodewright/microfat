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

	"github.com/nodewright/microfat/runtimeinfo"
)

const (
	binPlaceholder         = "{bin}"
	msPerSecond            = 1000.0
	halfDivisor            = 2.0
	medianDivisor          = 2
	maxCapturedStderrBytes = 16 * 1024
	cmdWaitDelay           = 2 * time.Second
	truncatedStderrSuffix  = "... (truncated)"
)

var ambientDispatchOverrideKeys = []string{
	"MICROFAT_FORCE_LEVEL",
	"MICROFAT_MAX_LEVEL",
	"MICROFAT_DISABLE_VARIANTS",
	"MICROFAT_POLICY",
	"MICROFAT_AVX512_DOWNCLOCK_PROTECTION",
	"MICROFAT_DRY_RUN",
	"MICROFAT_EXEC_MODE",
	"MICROFAT_CACHE_DIR",
	"MICROFAT_V3_WORKERS",
	"MICROFAT_DEBUG",
	"MICROFAT_LOG",
	"MICROFAT_AUTOTUNE",
	"MICROFAT_GC_PROFILE",
	"MICROFAT_CPU_POLICY",
	"MICROFAT_MEM_RATIO",
	"MICROFAT_LIVE_HEAP_ESTIMATE",
	"MICROFAT_EXPORT_META",
}

// CommandRunner executes a single binary invocation and returns its wall-clock elapsed duration.
type CommandRunner interface {
	Run(ctx context.Context, bin string, args []string, env []string) (time.Duration, error)
}

type execCommandRunner struct {
	timeout time.Duration
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	if b.truncated {
		return b.buf.String() + truncatedStderrSuffix
	}
	return b.buf.String()
}

func (r execCommandRunner) Run(ctx context.Context, bin string, args []string, env []string) (time.Duration, error) {
	runCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	// #nosec G204 -- caller explicitly configures the evaluated binary and command template without a shell.
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = env
	cmd.WaitDelay = cmdWaitDelay
	configureCommandProcessGroup(cmd)
	stderr := &limitedBuffer{limit: maxCapturedStderrBytes}
	cmd.Stdout = nil
	cmd.Stderr = stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}
		if msg != "" {
			return elapsed, fmt.Errorf("executing %s: %w (stderr: %s)", bin, err, msg)
		}
		return elapsed, fmt.Errorf("executing %s: %w", bin, err)
	}
	return elapsed, nil
}

type commandSplitter struct {
	tokens          []string
	cur             strings.Builder
	inToken         bool
	inSingle        bool
	inDouble        bool
	escaped         bool
	escapedInDouble bool
}

func (s *commandSplitter) flush() {
	if s.inToken {
		s.tokens = append(s.tokens, s.cur.String())
		s.cur.Reset()
		s.inToken = false
	}
}

func (s *commandSplitter) step(ch byte) {
	switch {
	case s.escaped:
		s.cur.WriteByte(ch)
		s.inToken = true
		s.escaped = false
	case s.escapedInDouble:
		s.stepDoubleEscape(ch)
	case s.inSingle:
		if ch == '\'' {
			s.inSingle = false
		} else {
			s.cur.WriteByte(ch)
		}
	case s.inDouble:
		s.stepDouble(ch)
	case ch == '\\':
		s.escaped = true
		s.inToken = true
	case ch == '\'':
		s.inSingle = true
		s.inToken = true
	case ch == '"':
		s.inDouble = true
		s.inToken = true
	case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
		s.flush()
	default:
		s.cur.WriteByte(ch)
		s.inToken = true
	}
}

func (s *commandSplitter) stepDouble(ch byte) {
	switch ch {
	case '"':
		s.inDouble = false
	case '\\':
		s.escapedInDouble = true
	default:
		s.cur.WriteByte(ch)
	}
}

func (s *commandSplitter) stepDoubleEscape(ch byte) {
	s.escapedInDouble = false
	switch ch {
	case '"', '\\', '$', '`':
		s.cur.WriteByte(ch)
	case '\n':
		// POSIX line continuation inside double quotes consumes both characters.
	default:
		s.cur.WriteByte('\\')
		s.cur.WriteByte(ch)
	}
}

// SplitCommandTemplate tokenizes a POSIX-style command template without invoking a shell,
// supporting single quotes, double quotes, POSIX double-quote backslash escapes, and requires at least one {bin} token.
func SplitCommandTemplate(tmpl string) ([]string, error) {
	var s commandSplitter
	for i := range len(tmpl) {
		s.step(tmpl[i])
	}

	if s.escaped || s.escapedInDouble {
		return nil, errors.New("bench-cmd ends with a trailing backslash escape")
	}
	if s.inSingle || s.inDouble {
		return nil, errors.New("bench-cmd contains an unterminated quote")
	}
	s.flush()

	if len(s.tokens) == 0 {
		return nil, errors.New("bench-cmd must not be empty")
	}
	if strings.TrimSpace(s.tokens[0]) == "" {
		return nil, errors.New("bench-cmd executable token must not be empty")
	}
	if !slices.ContainsFunc(s.tokens, func(tok string) bool { return strings.Contains(tok, binPlaceholder) }) {
		return nil, fmt.Errorf("bench-cmd must include %s placeholder", binPlaceholder)
	}
	return s.tokens, nil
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

func baseEvalEnvFrom(env []string) []string {
	cleaned := runtimeinfo.CleanChildEnv(env)
	filtered := make([]string, 0, len(cleaned))
	for _, entry := range cleaned {
		k, _, _ := strings.Cut(entry, "=")
		if slices.Contains(ambientDispatchOverrideKeys, k) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return overrideEnv(filtered, map[string]string{
		"MICROFAT_LOG":   "",
		"MICROFAT_DEBUG": "0",
	})
}

func baseEvalEnv() []string {
	return baseEvalEnvFrom(os.Environ())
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
