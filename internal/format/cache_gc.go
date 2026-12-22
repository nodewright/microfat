package format

// Cache inspection and garbage-collection status, kind, mount, and reason constants.
const (
	// MountExecExec indicates the cache directory filesystem allows execution.
	MountExecExec = "exec"
	// MountExecNoExec indicates the cache directory filesystem is mounted ST_NOEXEC.
	MountExecNoExec = "noexec"
	// MountExecUnknown indicates mount execution capability could not be determined on this platform.
	MountExecUnknown = "unknown"

	// CacheEntryKindDigest identifies a content-addressed 64-hex digest cache entry.
	CacheEntryKindDigest = "digest"
	// CacheEntryKindStaging identifies a temporary `.exec-*.tmp` staging entry.
	CacheEntryKindStaging = "staging"

	// CacheValidityValid indicates a safe, executable digest entry whose SHA-256 matches its filename.
	CacheValidityValid = "valid"
	// CacheValidityCorrupt indicates a safe, executable digest entry whose SHA-256 failed verification.
	CacheValidityCorrupt = "corrupt"
	// CacheValidityNonExecutable indicates a safe regular digest entry missing owner execute permission (0o100).
	CacheValidityNonExecutable = "non_executable"
	// CacheValidityStaging indicates a safe regular staging temp file.
	CacheValidityStaging = "staging"
	// CacheValidityUnsafe indicates an entry with unsafe file type, foreign ownership, or forbidden mode bits.
	CacheValidityUnsafe = "unsafe"

	// CacheGCReasonSuperseded identifies a digest entry removed because it is not retained by keep-digests.
	CacheGCReasonSuperseded = "superseded"
	// CacheGCReasonMaxAge identifies a digest entry removed because its age meets or exceeds --max-age.
	CacheGCReasonMaxAge = "max_age"
	// CacheGCReasonMaxBytes identifies a digest entry evicted in LRU order to satisfy --max-bytes.
	CacheGCReasonMaxBytes = "max_bytes"
	// CacheGCReasonStaleStaging identifies a stale `.exec-*.tmp` staging entry removed during GC.
	CacheGCReasonStaleStaging = "stale_staging"
)

// CacheStatusEntry describes a single managed entry (digest or staging) in the cache directory.
type CacheStatusEntry struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	SizeBytes     int64  `json:"size_bytes"`
	MtimeUnixNano int64  `json:"mtime_unix_nano"`
	Mtime         string `json:"mtime"`
	Mode          string `json:"mode"`
	Validity      string `json:"validity"`
	Valid         bool   `json:"valid"`
	Error         string `json:"error,omitempty"`
}

// CacheStatusReport represents structured output for `microfat cache status`.
type CacheStatusReport struct {
	Event             string             `json:"event"`
	TimestampUnixNano int64              `json:"timestamp_unix_nano"`
	CacheDir          string             `json:"cache_dir"`
	Exists            bool               `json:"exists"`
	MountExec         string             `json:"mount_exec"`
	EntryCount        int                `json:"entry_count"`
	TotalBytes        int64              `json:"total_bytes"`
	StagingCount      int                `json:"staging_count"`
	UnsafeCount       int                `json:"unsafe_count"`
	UntrackedCount    int                `json:"untracked_count"`
	Entries           []CacheStatusEntry `json:"entries"`
}

// CacheGCEntry describes a single entry removed (or planned for removal) during cache garbage collection.
type CacheGCEntry struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	SizeBytes     int64  `json:"size_bytes"`
	MtimeUnixNano int64  `json:"mtime_unix_nano"`
	Reason        string `json:"reason"`
}

// CacheGCReport represents structured output for `microfat cache gc` and `prewarm --prune`.
type CacheGCReport struct {
	Event              string         `json:"event"`
	TimestampUnixNano  int64          `json:"timestamp_unix_nano"`
	CacheDir           string         `json:"cache_dir"`
	Exists             bool           `json:"exists"`
	DryRun             bool           `json:"dry_run"`
	KeptDigests        []string       `json:"kept_digests,omitempty"`
	KeptCount          int            `json:"kept_count"`
	KeptBytes          int64          `json:"kept_bytes"`
	RemovedCount       int            `json:"removed_count"`
	ReclaimedBytes     int64          `json:"reclaimed_bytes"`
	RemainingCount     int            `json:"remaining_count"`
	RemainingBytes     int64          `json:"remaining_bytes"`
	SkippedUnsafeCount int            `json:"skipped_unsafe_count"`
	SkippedOtherCount  int            `json:"skipped_other_count"`
	Removed            []CacheGCEntry `json:"removed"`
}
