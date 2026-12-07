package homebrew

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckRejectsSymlinkCask(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realCask := filepath.Join(dir, "real.rb")
	linkCask := filepath.Join(dir, "microfat.rb")
	require.NoError(t, os.WriteFile(realCask, []byte("cask \"microfat\" do\n  version \"0.5.0\"\nend\n"), 0o600))
	require.NoError(t, os.Symlink(realCask, linkCask))

	err := check(t.Context(), linkCask, func(context.Context, string, string) (Evidence, error) {
		return Evidence{}, nil
	})
	require.Error(t, err)

	oversizedCask := filepath.Join(dir, "oversized.rb")
	require.NoError(t, os.WriteFile(oversizedCask, make([]byte, metadataLimit+1), 0o600))
	err = check(t.Context(), oversizedCask, func(context.Context, string, string) (Evidence, error) {
		return Evidence{}, nil
	})
	require.ErrorContains(t, err, "bounded regular file")
}
