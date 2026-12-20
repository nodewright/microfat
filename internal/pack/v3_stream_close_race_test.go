package pack

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
)

func TestV3StreamPacker_ConcurrentAddVariantAndClose(t *testing.T) {
	t.Parallel()

	const (
		racePayloadBytes = 64 * 1024
		raceIterations   = 10
		closeDelay       = 10 * time.Microsecond
		ownedDirMode     = 0o700
	)

	for _, useOwnedDir := range []bool{true, false} {
		name := "snapshot_tempdir"
		if useOwnedDir {
			name = "owned_variant_dir"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()
			variantDir := work
			if useOwnedDir {
				variantDir = filepath.Join(work, "owned")
				require.NoError(t, os.MkdirAll(variantDir, ownedDirMode))
			}

			stubPath := filepath.Join(work, "stub")
			require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

			v1Path := filepath.Join(variantDir, "v1")
			v2Path := filepath.Join(variantDir, "v2")
			require.NoError(t, os.WriteFile(v1Path, bytes.Repeat([]byte("A"), racePayloadBytes), ownedDirMode))
			require.NoError(t, os.WriteFile(v2Path, bytes.Repeat([]byte("B"), racePayloadBytes), ownedDirMode))

			for range raceIterations {
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = filepath.Join(work, "race.fat")
				opts.FormatVersion = format.FormatVersion3
				if useOwnedDir {
					opts.OwnedVariantDir = variantDir
				}
				opts.SkipELFValidation = true
				opts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}

				sp, err := NewV3StreamPacker(opts)
				require.NoError(t, err)

				var wg sync.WaitGroup
				wg.Go(func() {
					_ = sp.AddVariant(t.Context(), "v1", v1Path)
				})
				wg.Go(func() {
					time.Sleep(closeDelay)
					_ = sp.Close()
				})
				wg.Wait()
				require.NoError(t, sp.Close())
			}
		})
	}
}
