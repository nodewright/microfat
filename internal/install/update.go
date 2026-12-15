package install

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
)

// Installation is a read-only observation, not authorization to mutate it.
type Installation struct {
	Owner   Owner
	Running Generation
	Current Generation
}

// ReadInstallation inspects a validated physical CLI path, including both the
// running and active generations. It never creates a lock or repairs links.
func ReadInstallation(physical string) (Installation, error) {
	var result Installation
	if !isPhysicalGenerationCLI(physical) {
		return result, ErrOwnership
	}
	err := inspectDiscoveryGeneration(physical, func(root *os.Root, owner Owner, running Generation) error {
		observed, _, err := readInstallationFromRoot(root, owner, running, false, os.Geteuid())
		result = observed
		return err
	})
	return result, err
}

// InspectUpdateObservation performs single-pass discovery, installation inspection,
// and optional update-snapshot capture for the running executable path.
// Snapshot, owner, and updateFileIdentities capture is gated strictly on
// captureSnapshot && observed.Owner.UID == os.Geteuid() && observed.Running.ID == observed.Current.ID
// so non-owner read-only checks on system installations report capability without ErrOwnership.
func InspectUpdateObservation(original, physical string, captureSnapshot bool) (
	managed bool, observed Installation, snapshot Snapshot, err error,
) {
	return inspectUpdateObservationForUID(original, physical, captureSnapshot, os.Geteuid())
}

func inspectUpdateObservationForUID(original, physical string, captureSnapshot bool, euid int) (
	managed bool, observed Installation, snapshot Snapshot, err error,
) {
	managed = IsGenerationPath(original) || IsGenerationPath(physical)
	if !managed {
		_, statErr := os.Lstat(filepath.Join(filepath.Dir(physical), generationFile))
		managed = statErr == nil || !errors.Is(statErr, os.ErrNotExist)
	}
	if !managed {
		return false, observed, snapshot, nil
	}
	if original != physical || !isPhysicalGenerationCLI(physical) {
		return true, observed, snapshot, fmt.Errorf("%w: launch must identify a physical generation, not a moving entrypoint", ErrDiscovery)
	}
	discoveryDone := false
	err = inspectDiscoveryGeneration(physical, func(root *os.Root, owner Owner, running Generation) error {
		discoveryDone = true
		var snapErr error
		observed, snapshot, snapErr = readInstallationFromRoot(root, owner, running, captureSnapshot, euid)
		return snapErr
	})
	if err != nil && !discoveryDone {
		return true, observed, Snapshot{}, fmt.Errorf("%w: %w", ErrDiscovery, err)
	}
	if err != nil {
		return true, observed, Snapshot{}, err
	}
	return true, observed, snapshot, nil
}

func isPhysicalGenerationCLI(physical string) bool {
	return filepath.IsAbs(physical) && filepath.Clean(physical) == physical &&
		IsGenerationPath(physical) && filepath.Base(physical) == "microfat"
}

func readInstallationFromRoot(
	root *os.Root, owner Owner, running Generation, captureSnapshot bool, euid int,
) (Installation, Snapshot, error) {
	result := Installation{Owner: owner, Running: running}
	var snapshot Snapshot
	target, err := selectedTarget(root)
	if err != nil || target == "" {
		return result, snapshot, errors.Join(ErrChanged, err)
	}
	id := filepath.Base(target)
	if target != filepath.Join(generationDir, id) {
		return result, snapshot, ErrOwnership
	}
	result.Current, err = readGenerationForUID(root, id, owner.UID)
	if err != nil {
		return result, snapshot, err
	}
	if id == running.ID {
		if !sameRelease(result.Current, running) {
			return result, snapshot, ErrChanged
		}
	} else {
		for _, name := range Products() {
			if err := verifyFileForUID(root, filepath.Join(generationDir, id, name), result.Current.Files[name], owner.UID); err != nil {
				return result, snapshot, fmt.Errorf("%w: %w", ErrCorrupt, err)
			}
		}
	}
	binInfo, err := checkExistingLinksInfo(Paths{Bin: owner.Bin, Store: owner.Store}, owner.UID)
	if err != nil {
		return result, snapshot, err
	}
	if captureSnapshot && result.Owner.UID == euid && result.Running.ID == result.Current.ID {
		snapshot, err = captureUpdateSnapshot(root, binInfo, owner, target, result.Current)
		if err != nil {
			return result, Snapshot{}, err
		}
	}
	after, err := selectedTarget(root)
	if err != nil || after != target {
		return result, Snapshot{}, errors.Join(ErrChanged, err)
	}
	return result, snapshot, nil
}

func captureUpdateSnapshot(root *os.Root, binInfo os.FileInfo, owner Owner, target string, current Generation) (Snapshot, error) {
	var snapshot Snapshot
	storeInfo, err := root.Stat(".")
	if err != nil {
		return snapshot, err
	}
	ownerCopy := owner
	currentCopy := current
	currentCopy.Files = maps.Clone(current.Files)
	updateFiles, err := updateFileIdentitiesFromRoot(root, current.ID)
	if err != nil {
		return snapshot, err
	}
	return Snapshot{
		paths:         Paths{Bin: owner.Bin, Store: owner.Store},
		owner:         &ownerCopy,
		binInfo:       binInfo,
		storeInfo:     storeInfo,
		currentTarget: target,
		current:       &currentCopy,
		updateOnly:    true,
		updateFiles:   updateFiles,
	}, nil
}

func checkExistingLinks(paths Paths, uid int) error {
	_, err := checkExistingLinksInfo(paths, uid)
	return err
}

func checkExistingLinksInfo(paths Paths, uid int) (os.FileInfo, error) {
	if err := validateAncestors(paths.Bin, false); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(paths.Bin)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if err := validateReadInfo(info, true, uid); err != nil {
		return nil, err
	}
	for _, name := range Products() {
		target, err := root.Readlink(name)
		if err != nil || target != filepath.Join(paths.Store, currentLink, name) {
			return nil, errors.Join(fmt.Errorf("%w: %s", ErrConflict, name), err)
		}
	}
	return info, nil
}

// InspectUpdate captures an existing, healthy, active installation. A delayed
// process cannot update a generation other than the one from which it started.
func InspectUpdate(physical string) (Snapshot, error) {
	return inspectUpdateForUID(physical, os.Geteuid())
}

func inspectUpdateForUID(physical string, euid int) (Snapshot, error) {
	var snapshot Snapshot
	if !isPhysicalGenerationCLI(physical) {
		return snapshot, ErrOwnership
	}
	_, observed, snapshot, err := inspectUpdateObservationForUID(physical, physical, true, euid)
	if err != nil {
		return snapshot, err
	}
	if observed.Running.ID != observed.Current.ID {
		return snapshot, fmt.Errorf("%w: restart through the public microfat entrypoint", ErrChanged)
	}
	if observed.Owner.UID != euid || !snapshot.updateOnly {
		return Snapshot{}, ErrOwnership
	}
	return snapshot, nil
}

func (op *operation) checkUpdateSnapshot(snapshot Snapshot) error {
	if snapshot.owner == nil || snapshot.current == nil {
		return ErrOwnership
	}
	if err := op.checkRoots(); err != nil {
		return err
	}
	if err := op.checkOwner(snapshot.owner); err != nil {
		return err
	}
	current, err := activeGeneration(op.store)
	if err != nil || current.ID != snapshot.current.ID || !sameRelease(current, *snapshot.current) {
		return errors.Join(ErrChanged, err)
	}
	if err := verifyGeneration(op.store, current); err != nil {
		return err
	}
	for name, expected := range snapshot.updateFiles {
		actual, err := op.store.Lstat(name)
		if err != nil || !os.SameFile(expected, actual) {
			return errors.Join(ErrChanged, err)
		}
	}
	return checkExistingLinks(snapshot.paths, snapshot.owner.UID)
}

func (op *operation) checkUpdateSnapshotMetadata(snapshot Snapshot) error {
	if snapshot.owner == nil || snapshot.current == nil {
		return ErrOwnership
	}
	if err := op.checkRoots(); err != nil {
		return err
	}
	if err := op.checkOwner(snapshot.owner); err != nil {
		return err
	}
	current, err := activeGeneration(op.store)
	if err != nil || current.ID != snapshot.current.ID || !sameRelease(current, *snapshot.current) {
		return errors.Join(ErrChanged, err)
	}
	generation := filepath.Join(generationDir, snapshot.current.ID)
	for _, name := range updateFileNames(snapshot.current.ID) {
		expected, ok := snapshot.updateFiles[name]
		if !ok {
			return ErrChanged
		}
		actual, err := op.store.Lstat(name)
		if err != nil {
			return errors.Join(ErrChanged, err)
		}
		if err := validateInfo(actual, name == generation, true); err != nil {
			return errors.Join(ErrChanged, err)
		}
		if !os.SameFile(expected, actual) || actual.Size() != expected.Size() ||
			actual.Mode() != expected.Mode() || !actual.ModTime().Equal(expected.ModTime()) {
			return ErrChanged
		}
	}
	return checkExistingLinks(snapshot.paths, snapshot.owner.UID)
}

func updateFileNames(generationID string) []string {
	generation := filepath.Join(generationDir, generationID)
	const fixedEntries = 3
	names := make([]string, 0, fixedEntries+len(Products()))
	names = append(names, ownerFile, generation, filepath.Join(generation, generationFile))
	for _, name := range Products() {
		names = append(names, filepath.Join(generation, name))
	}
	return names
}

// Pin inodes as well as contents: replacing a product with identical bytes still
// invalidates the source identity captured by the running updater.
func updateFileIdentities(snapshot Snapshot) (map[string]os.FileInfo, error) {
	root, err := os.OpenRoot(snapshot.paths.Store)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return updateFileIdentitiesFromRoot(root, snapshot.current.ID)
}

func updateFileIdentitiesFromRoot(root *os.Root, generationID string) (map[string]os.FileInfo, error) {
	names := updateFileNames(generationID)
	files := make(map[string]os.FileInfo, len(names))
	for _, name := range names {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		files[name] = info
	}
	return files, nil
}
