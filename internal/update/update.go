// Package update coordinates explicit release checks and owned-generation updates.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nodewright/microfat/internal/builder"
	"github.com/nodewright/microfat/internal/install"
	"github.com/nodewright/microfat/internal/installrelease"
)

const (
	metadataOnly     = "metadata_only"
	notPerformed     = "not_performed"
	artifactVerified = "artifact_verified"
	homebrew         = "homebrew"
	unmanaged        = "unmanaged"
)

type Options struct {
	Check, AllowDowngrade, System          bool
	Version, Staging, Cosign, CosignSHA256 string
}

func (o Options) Validate() error {
	if o.Version != "" {
		if _, err := installrelease.ParseVersion(o.Version); err != nil {
			return err
		}
	}
	if o.AllowDowngrade && o.Version == "" {
		return errors.New("--allow-downgrade requires --version")
	}
	if (o.Cosign == "") != (o.CosignSHA256 == "") {
		return errors.New("--cosign and --cosign-sha256 must be supplied together")
	}
	if o.Check && (o.AllowDowngrade || o.System || o.Staging != "" || o.Cosign != "" || o.CosignSHA256 != "") {
		return errors.New("--check cannot use mutation-only flags")
	}
	for _, p := range []struct{ name, value string }{
		{"--staging-dir", o.Staging},
		{"--cosign", o.Cosign},
	} {
		if p.value != "" && (!filepath.IsAbs(p.value) || filepath.Clean(p.value) != p.value) {
			return fmt.Errorf("%s must be a clean absolute path", p.name)
		}
	}
	if o.CosignSHA256 != "" {
		digest, err := hex.DecodeString(o.CosignSHA256)
		if err != nil || len(digest) != sha256.Size || o.CosignSHA256 != strings.ToLower(o.CosignSHA256) {
			return errors.New("--cosign-sha256 must be a lowercase 64-character hex SHA-256 digest")
		}
	}
	return nil
}

type Result struct {
	SchemaVersion   int     `json:"schema_version"`
	Status          string  `json:"status"`
	RunningVersion  *string `json:"running_version"`
	CurrentVersion  *string `json:"current_version"`
	TargetVersion   *string `json:"target_version"`
	UpdateAvailable bool    `json:"update_available"`
	Management      *string `json:"management"`
	CanSelfUpdate   bool    `json:"can_self_update"`
	Verification    string  `json:"verification"`
	Activated       bool    `json:"activated"`
	Error           string  `json:"error,omitempty"`
	Guidance        string  `json:"guidance,omitempty"`
}

type releaseClient interface {
	Published(context.Context, string, string) (string, error)
	PrepareVerifier(context.Context, string, string, installrelease.Cosign) (installrelease.Cosign, error)
	Acquire(context.Context, string, string, string, installrelease.Verifier) (install.Generation, string, error)
}

type Service struct {
	version, goos, arch string
	uid                 int
	executable          func() (string, error)
	client              releaseClient
	apply               func(context.Context, install.Snapshot, install.Generation, string, install.ApplyOptions) (install.Result, error)
}

func NewService(version string) *Service {
	return &Service{version: version, goos: runtime.GOOS, arch: runtime.GOARCH, uid: os.Geteuid(),
		executable: builder.ResolveInstallationExecutable, client: installrelease.NewClient(), apply: install.Apply}
}

func (s *Service) Run(ctx context.Context, opts Options) (Result, error) {
	result := Result{SchemaVersion: 1, Status: "error", Verification: notPerformed}
	err := s.run(ctx, opts, &result)
	if err != nil {
		result.Status, result.Error = "error", err.Error()
	}
	return result, err
}

func (s *Service) run(ctx context.Context, opts Options, result *Result) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.goos != "linux" || (s.arch != "amd64" && s.arch != "arm64") {
		return errors.New("update supports Linux amd64 and arm64")
	}
	running, err := installrelease.ParseVersion(s.version)
	if err != nil {
		return fmt.Errorf("cannot determine a supported stable running version; use the verified installer: %w", err)
	}
	result.RunningVersion, result.CurrentVersion = &running, &running
	physical, err := s.executable()
	if err != nil {
		return err
	}
	snapshot, err := s.inspect(physical, opts, result)
	if err != nil {
		return err
	}
	target, err := s.client.Published(ctx, opts.Version, s.arch)
	if err != nil {
		return err
	}
	result.TargetVersion, result.Verification = &target, metadataOnly
	comparison := installrelease.CompareVersions(target, *result.CurrentVersion)
	result.UpdateAvailable = comparison > 0
	result.Status = selectionStatus(comparison, opts.Version != "")
	if opts.Check {
		return nil
	}
	if comparison == 0 || (comparison < 0 && opts.Version == "") {
		return nil
	}
	if comparison < 0 && !opts.AllowDowngrade {
		return errors.New("refusing downgrade; select --version and --allow-downgrade explicitly")
	}
	return s.activate(ctx, opts, snapshot, target, physical, result)
}

func selectionStatus(comparison int, explicit bool) string {
	if comparison > 0 {
		return "update_available"
	}
	if comparison == 0 {
		return "current"
	}
	if explicit {
		return "selected_older"
	}
	return "installed_newer"
}

func (s *Service) inspect(physical string, opts Options, result *Result) (install.Snapshot, error) {
	managed, observed, snapshot, err := install.InspectUpdateObservation(physical, physical, !opts.Check)
	if err != nil {
		if errors.Is(err, install.ErrDiscovery) {
			result.Guidance = "Inspect the managed installation and use the verified installer for explicit repair."
		} else if managed {
			management := install.OwnerKind
			result.Management = &management
		}
		return install.Snapshot{}, err
	}
	if !managed {
		management, err := externalManagement(physical)
		if err != nil {
			return install.Snapshot{}, err
		}
		result.Management = &management
		result.Guidance = externalGuidance(management)
		if !opts.Check {
			return install.Snapshot{}, errors.New(result.Guidance)
		}
		return install.Snapshot{}, nil
	}
	management := install.OwnerKind
	result.Management = &management
	if observed.Running.Version != *result.RunningVersion || observed.Running.Arch != s.arch || observed.Current.Arch != s.arch {
		return install.Snapshot{}, errors.New("running build identity disagrees with installation metadata")
	}
	result.CurrentVersion = &observed.Current.Version
	sameGeneration := observed.Running.ID == observed.Current.ID
	result.CanSelfUpdate = sameGeneration && observed.Owner.UID == s.uid
	if !sameGeneration {
		result.Guidance = "Restart through the public microfat entrypoint; a different generation is active."
	}
	if observed.Owner.UID != s.uid {
		result.Guidance = "Run the update as the installation owner; system installations require root and --system."
	}
	if opts.Check {
		return install.Snapshot{}, nil
	}
	if opts.System && s.uid != 0 {
		return install.Snapshot{}, errors.New("--system requires root")
	}
	if s.uid == 0 && !opts.System {
		return install.Snapshot{}, errors.New("root updates require explicit --system; no sudo is invoked")
	}
	if !result.CanSelfUpdate || snapshot.Owner() == nil {
		return install.Snapshot{}, fmt.Errorf("%w: %s", install.ErrChanged, result.Guidance)
	}
	return snapshot, nil
}

func (s *Service) activate(
	ctx context.Context, opts Options, snapshot install.Snapshot, target, physical string, result *Result,
) (err error) {
	staging, err := installrelease.Staging(opts.Staging)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(staging)) }()
	verifier, err := s.client.PrepareVerifier(ctx, s.arch, staging, installrelease.Cosign{Path: opts.Cosign, SHA256: opts.CosignSHA256})
	if err != nil {
		return err
	}
	generation, source, err := s.client.Acquire(ctx, target, s.arch, staging, verifier)
	if err != nil {
		return err
	}
	result.Verification = artifactVerified
	currentExecutable, err := s.executable()
	if err != nil || currentExecutable != physical {
		return errors.Join(install.ErrChanged, err)
	}
	applied, err := s.apply(ctx, snapshot, generation, source, install.ApplyOptions{})
	result.Activated = applied.Activated
	if applied.Activated {
		result.CurrentVersion = &applied.Generation.Version
		result.UpdateAvailable = false
		result.CanSelfUpdate = false
	}
	if err != nil {
		if applied.Activated {
			return fmt.Errorf("v%s is active, but update completion failed: %w", applied.Generation.Version, err)
		}
		return err
	}
	result.Status, result.UpdateAvailable = "updated", false
	if installrelease.CompareVersions(target, *result.RunningVersion) < 0 {
		result.Status = "downgraded"
	}
	result.CurrentVersion = &applied.Generation.Version
	result.Guidance = "The selected release is active. Start subsequent commands through the public entrypoint."
	return nil
}
