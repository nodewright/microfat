package microarch

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestARM64RustTargetFeatures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		tier     string
		expected string
	}{
		{tier: ARM64v8_0, expected: "+neon"},
		{tier: ARM64v8_1, expected: "+neon,+lse,+crc"},
		{tier: ARM64v8_2, expected: "+neon,+lse,+crc,+fp16"},
		{tier: ARM64v8_3, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc"},
		{tier: ARM64v8_4, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod"},
		{tier: ARM64v8_5, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit"},
		{tier: ARM64v8_6, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16"},
		{tier: ARM64v8_7, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+wfxt"},
		{tier: ARM64v8_8, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+wfxt,+mops,+hbc"},
		{tier: ARM64v8_9, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+wfxt,+mops,+hbc,+gcs,+the"},
		{tier: ARM64v9_0, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+sve"},
		{tier: ARM64v9_1, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve"},
		{tier: ARM64v9_2, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve,+sve2"},
		{tier: ARM64v9_3, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve,+sve2,+sme"},
		{tier: ARM64v9_4, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve,+sve2,+sme"},
		{tier: ARM64v9_5, expected: "+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve,+sve2,+sme,+sme2"},
	}

	for _, tc := range tests {
		t.Run(tc.tier, func(t *testing.T) {
			t.Parallel()
			feats, err := ARM64RustTargetFeatures(tc.tier)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, strings.Join(feats, ","))

			// Mutating the returned slice must not affect subsequent calls.
			feats[0] = "mutated"
			again, err := ARM64RustTargetFeatures(tc.tier)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, strings.Join(again, ","))
		})
	}

	t.Run("prefixed and invalid tiers", func(t *testing.T) {
		t.Parallel()
		feats, err := ARM64RustTargetFeatures("aarch64_V8.2")
		require.NoError(t, err)
		assert.Equal(t, []string{"+neon", "+lse", "+crc", "+fp16"}, feats)

		for _, bad := range []string{"", "v1", "v9.6", "amd64_v8.0"} {
			_, err := ARM64RustTargetFeatures(bad)
			require.Error(t, err, "expected error for tier %q", bad)
		}
	})
}

func TestCanonicalRustflagsForTier(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		arch     string
		tier     string
		expected []string
	}{
		{name: "amd64 v1", arch: ArchAMD64, tier: AMD64v1, expected: []string{"-C", "target-cpu=x86-64"}},
		{name: "amd64 v2", arch: ArchAMD64, tier: AMD64v2, expected: []string{"-C", "target-cpu=x86-64-v2"}},
		{name: "amd64 v3", arch: "x86_64", tier: "V3", expected: []string{"-C", "target-cpu=x86-64-v3"}},
		{name: "amd64 v4", arch: "x86-64", tier: "amd64_v4", expected: []string{"-C", "target-cpu=x86-64-v4"}},
		{name: "arm64 v8.0", arch: ArchARM64, tier: ARM64v8_0, expected: []string{"-C", "target-feature=+neon"}},
		{
			name:     "arm64 v8.2 alias",
			arch:     "aarch64",
			tier:     ARM64v8_2,
			expected: []string{"-C", "target-feature=+neon,+lse,+crc,+fp16"},
		},
		{
			name: "arm64 v9.5",
			arch: ArchARM64,
			tier: ARM64v9_5,
			expected: []string{
				"-C",
				"target-feature=+neon,+lse,+crc,+fp16,+jsconv,+fcma,+rcpc,+dpb,+dotprod,+dit,+i8mm,+bf16,+sve,+sve2,+sme,+sme2",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			flags, err := CanonicalRustflagsForTier(tc.arch, tc.tier)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, flags)
			require.NoError(t, ValidateRustflagsForTier(tc.arch, tc.tier, flags))
		})
	}

	t.Run("all supported tiers round-trip validation", func(t *testing.T) {
		t.Parallel()
		for _, tier := range []string{AMD64v1, AMD64v2, AMD64v3, AMD64v4} {
			flags, err := CanonicalRustflagsForTier(ArchAMD64, tier)
			require.NoError(t, err)
			require.NoError(t, ValidateRustflagsForTier(ArchAMD64, tier, flags))
		}
		for _, req := range arm64LevelRequirements {
			flags, err := CanonicalRustflagsForTier(ArchARM64, req.Level)
			require.NoError(t, err)
			require.NoError(t, ValidateRustflagsForTier(ArchARM64, req.Level, flags))
		}
	})

	t.Run("unsupported arch and tier errors", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			arch string
			tier string
		}{
			{arch: "mips64", tier: "v1"},
			{arch: "", tier: "v1"},
			{arch: ArchAMD64, tier: "v5"},
			{arch: ArchAMD64, tier: "v8.0"},
			{arch: ArchARM64, tier: "v1"},
			{arch: ArchARM64, tier: "v9.6"},
			{arch: ArchARM64, tier: "amd64_v8.2"},
		} {
			_, err := CanonicalRustflagsForTier(tc.arch, tc.tier)
			require.Error(t, err)
		}
	})
}

func TestValidateRustflagsForTier_GeneralAndParsing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		arch    string
		tier    string
		flags   []string
		wantErr string
	}{
		{
			name:  "empty flags",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: nil,
		},
		{
			name:  "non target codegen and remap flags allowed",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"-C", "opt-level=3", "-Clto=thin", "-C", "linker=rust-lld", "--remap-path-prefix=/src=/build"},
		},
		{
			name:  "case and whitespace trimmed -Ckey=val",
			arch:  ArchAMD64,
			tier:  AMD64v3,
			flags: []string{" -CTarget-CPU=X86-64-V2 ", "-C target-feature=-crt-static,+AVX2"},
		},
		{
			name:    "reject 0x1f delimiter",
			arch:    ArchAMD64,
			tier:    AMD64v3,
			flags:   []string{"-C", "opt-level=3\x1f-Ctarget-cpu=native"},
			wantErr: "forbidden control byte",
		},
		{
			name:    "reject NUL byte",
			arch:    ArchARM64,
			tier:    ARM64v8_2,
			flags:   []string{"-Ctarget-feature=+neon\x00"},
			wantErr: "forbidden control byte",
		},
		{
			name:    "reject response file",
			arch:    ArchAMD64,
			tier:    AMD64v1,
			flags:   []string{"@flags.rsp"},
			wantErr: "response files (@file)",
		},
		{
			name:    "reject whitespace-padded response file",
			arch:    ArchARM64,
			tier:    ARM64v8_0,
			flags:   []string{" @/tmp/extra.args "},
			wantErr: "response files (@file)",
		},
		{
			name:    "reject dangling -C",
			arch:    ArchAMD64,
			tier:    AMD64v1,
			flags:   []string{"-C"},
			wantErr: "dangling -C",
		},
		{
			name:    "reject target-cpu without equals",
			arch:    ArchAMD64,
			tier:    AMD64v1,
			flags:   []string{"-C", "target-cpu"},
			wantErr: "non-empty CPU name",
		},
		{
			name:    "reject empty target-cpu",
			arch:    ArchARM64,
			tier:    ARM64v8_0,
			flags:   []string{"-Ctarget-cpu="},
			wantErr: "non-empty CPU name",
		},
		{
			name:    "reject target-feature without equals",
			arch:    ArchARM64,
			tier:    ARM64v8_0,
			flags:   []string{"-C", "target-feature"},
			wantErr: "feature specification",
		},
		{
			name:  "allow empty target-feature specification",
			arch:  ArchARM64,
			tier:  ARM64v8_0,
			flags: []string{"-C", "target-feature="},
		},
		{
			name:    "reject malformed target-feature token lacking prefix",
			arch:    ArchARM64,
			tier:    ARM64v8_0,
			flags:   []string{"-Ctarget-feature=neon"},
			wantErr: "invalid target-feature token",
		},
		{
			name:    "reject unsupported architecture",
			arch:    "s390x",
			tier:    "v1",
			flags:   []string{"-C", "opt-level=2"},
			wantErr: "unsupported target architecture",
		},
		{
			name:    "reject invalid tier",
			arch:    ArchAMD64,
			tier:    "v9",
			flags:   []string{"-C", "opt-level=2"},
			wantErr: "invalid microarchitecture tier",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRustflagsForTier(tc.arch, tc.tier, tc.flags)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateRustflagsForTier_AMD64(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		tier    string
		flags   []string
		wantErr bool
	}{
		{name: "v1 accepts x86-64", tier: AMD64v1, flags: []string{"-C", "target-cpu=x86-64"}},
		{name: "v1 accepts x86-64-v1", tier: AMD64v1, flags: []string{"-Ctarget-cpu=x86-64-v1"}},
		{name: "v3 accepts x86-64-v2", tier: AMD64v3, flags: []string{"-C", "target-cpu=x86-64-v2"}},
		{name: "v2 rejects x86-64-v3", tier: AMD64v2, flags: []string{"-C", "target-cpu=x86-64-v3"}, wantErr: true},
		{name: "v4 rejects native", tier: AMD64v4, flags: []string{"-C", "target-cpu=native"}, wantErr: true},
		{name: "v4 rejects generic", tier: AMD64v4, flags: []string{"-C", "target-cpu=generic"}, wantErr: true},
		{name: "v4 rejects skylake", tier: AMD64v4, flags: []string{"-C", "target-cpu=skylake"}, wantErr: true},
		{name: "v1 accepts -crt-static (glibc dynamic)", tier: AMD64v1, flags: []string{"-C", "target-feature=-crt-static"}},
		{name: "v1 accepts +crt-static", tier: AMD64v1, flags: []string{"-Ctarget-feature=+crt-static"}},
		{name: "v1 accepts negated avx2", tier: AMD64v1, flags: []string{"-C", "target-feature=-avx2"}},
		{name: "v1 accepts +sse2", tier: AMD64v1, flags: []string{"-C", "target-feature=+sse,+sse2"}},
		{name: "v1 rejects +sse4.2", tier: AMD64v1, flags: []string{"-C", "target-feature=+sse4.2"}, wantErr: true},
		{
			name:  "v2 accepts all v2 features",
			tier:  AMD64v2,
			flags: []string{"-C", "target-feature=+sse3,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16,+cmpxchg16b,+lahfsahf"},
		},
		{name: "v2 rejects +avx2", tier: AMD64v2, flags: []string{"-Ctarget-feature=+avx2"}, wantErr: true},
		{
			name:  "v3 accepts all v3 features",
			tier:  AMD64v3,
			flags: []string{"-C", "target-feature=+avx,+avx2,+bmi1,+bmi2,+fma,+f16c,+lzcnt,+movbe"},
		},
		{name: "v3 rejects +avx512f", tier: AMD64v3, flags: []string{"-C", "target-feature=+avx512f"}, wantErr: true},
		{
			name:  "v4 accepts all v4 features",
			tier:  AMD64v4,
			flags: []string{"-C", "target-feature=+avx512f,+avx512bw,+avx512cd,+avx512dq,+avx512vl"},
		},
		{name: "v4 rejects optional +aes", tier: AMD64v4, flags: []string{"-C", "target-feature=+aes"}, wantErr: true},
		{name: "v4 rejects optional +sha", tier: AMD64v4, flags: []string{"-C", "target-feature=+sha"}, wantErr: true},
		{name: "v4 rejects optional +vaes", tier: AMD64v4, flags: []string{"-C", "target-feature=+vaes"}, wantErr: true},
		{name: "v4 rejects unrecognized +avx512vnni", tier: AMD64v4, flags: []string{"-C", "target-feature=+avx512vnni"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRustflagsForTier(ArchAMD64, tc.tier, tc.flags)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateRustflagsForTier_ARM64(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		tier    string
		flags   []string
		wantErr bool
	}{
		{name: "accepts generic cpu", tier: ARM64v8_0, flags: []string{"-C", "target-cpu=generic"}},
		{name: "rejects native cpu", tier: ARM64v9_5, flags: []string{"-C", "target-cpu=native"}, wantErr: true},
		{name: "rejects neoverse-n1", tier: ARM64v8_2, flags: []string{"-Ctarget-cpu=neoverse-n1"}, wantErr: true},
		{name: "rejects cortex-a72", tier: ARM64v8_0, flags: []string{"-C", "target-cpu=cortex-a72"}, wantErr: true},
		{name: "rejects apple-m1", tier: ARM64v8_5, flags: []string{"-C", "target-cpu=apple-m1"}, wantErr: true},
		{name: "allows -crt-static and +crt-static", tier: ARM64v8_0, flags: []string{"-C", "target-feature=+crt-static,-crt-static,-neon"}},
		{name: "v8.0 accepts +neon and +v8a", tier: ARM64v8_0, flags: []string{"-C", "target-feature=+neon,+v8a"}},
		{name: "v8.0 rejects +v8.0a", tier: ARM64v8_0, flags: []string{"-C", "target-feature=+v8.0a"}, wantErr: true},
		{name: "v8.0 rejects +lse", tier: ARM64v8_0, flags: []string{"-C", "target-feature=+lse"}, wantErr: true},
		{name: "v8.1 accepts +lse,+crc", tier: ARM64v8_1, flags: []string{"-C", "target-feature=+lse,+crc"}},
		{name: "v8.2 accepts +fp16", tier: ARM64v8_2, flags: []string{"-C", "target-feature=+fp16"}},
		{name: "v8.2 rejects +v8.1a meta-feature", tier: ARM64v8_2, flags: []string{"-C", "target-feature=+v8.1a"}, wantErr: true},
		{name: "v8.2 rejects +v8.2a meta-feature", tier: ARM64v8_2, flags: []string{"-C", "target-feature=+v8.2a"}, wantErr: true},
		{name: "v8.3 accepts +jsconv,+fcma,+rcpc", tier: ARM64v8_3, flags: []string{"-C", "target-feature=+jsconv,+fcma,+rcpc"}},
		{name: "v8.5 rejects +v8.3a meta-feature", tier: ARM64v8_5, flags: []string{"-C", "target-feature=+v8.3a"}, wantErr: true},
		{name: "v8.5 rejects +v8.5a meta-feature", tier: ARM64v8_5, flags: []string{"-C", "target-feature=+v8.5a"}, wantErr: true},
		{name: "v8.4 accepts +dpb,+dotprod", tier: ARM64v8_4, flags: []string{"-C", "target-feature=+dpb,+dotprod"}},
		{name: "v8.5 accepts +dit", tier: ARM64v8_5, flags: []string{"-C", "target-feature=+dit"}},
		{name: "v8.6 accepts +i8mm,+bf16", tier: ARM64v8_6, flags: []string{"-C", "target-feature=+i8mm,+bf16"}},
		{name: "v8.7 accepts +wfxt", tier: ARM64v8_7, flags: []string{"-C", "target-feature=+wfxt"}},
		{name: "v8.8 accepts +mops,+hbc", tier: ARM64v8_8, flags: []string{"-C", "target-feature=+mops,+hbc"}},
		{name: "v8.9 accepts +gcs,+the", tier: ARM64v8_9, flags: []string{"-C", "target-feature=+gcs,+the"}},
		{name: "v8.9 rejects +v8.9a meta-feature", tier: ARM64v8_9, flags: []string{"-C", "target-feature=+v8.9a"}, wantErr: true},
		{name: "v9.0 accepts +sve", tier: ARM64v9_0, flags: []string{"-C", "target-feature=+sve"}},
		{name: "v9.0 rejects +v9a meta-feature", tier: ARM64v9_0, flags: []string{"-C", "target-feature=+v9a"}, wantErr: true},
		{name: "v9.0 rejects +i8mm (DAG incomparable with v8.6)", tier: ARM64v9_0, flags: []string{"-C", "target-feature=+i8mm"}, wantErr: true},
		{name: "v8.6 rejects +sve (DAG incomparable with v9.0)", tier: ARM64v8_6, flags: []string{"-C", "target-feature=+sve"}, wantErr: true},
		{name: "v8.9 rejects +sve", tier: ARM64v8_9, flags: []string{"-C", "target-feature=+sve"}, wantErr: true},
		{name: "v9.2 accepts +sve2 and rejects +wfxt", tier: ARM64v9_2, flags: []string{"-C", "target-feature=+sve2"}},
		{name: "v9.2 rejects +wfxt (v8.7 branch)", tier: ARM64v9_2, flags: []string{"-C", "target-feature=+wfxt"}, wantErr: true},
		{name: "v9.3 accepts +sme", tier: ARM64v9_3, flags: []string{"-C", "target-feature=+sme"}},
		{name: "v9.5 rejects +v9.4a meta-feature", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+v9.4a"}, wantErr: true},
		{name: "v9.5 accepts +sme2", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+sme2"}},
		{name: "v9.5 rejects +v9.5a meta-feature", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+v9.5a"}, wantErr: true},
		{name: "rejects v9.6a", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+v9.6a"}, wantErr: true},
		{name: "rejects v9.7a", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+v9.7a"}, wantErr: true},
		{name: "rejects unrecognized feature", tier: ARM64v9_5, flags: []string{"-C", "target-feature=+rcpc3"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRustflagsForTier(ArchARM64, tc.tier, tc.flags)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("rejects all optional non-DAG crypto and security extensions", func(t *testing.T) {
		t.Parallel()
		rejected := []string{
			"aes", "sha2", "sha3", "sm4", "pmull", "crypto",
			"sve-aes", "sve-aes2", "sve-sha3", "sve-sm4",
			"sve2-aes", "sve2-sha3", "sve2-sm4", "ssve-aes",
			"rand", "mte", "paca", "pacg", "bti",
			"lse128", "f32mm", "f64mm", "sve2-bitperm", "sve-bitperm",
			"fp8", "fp8fma", "fp8dot2", "fp8dot4",
			"ssve-fp8fma", "ssve-fp8dot2", "ssve-fp8dot4",
		}
		for _, feat := range rejected {
			err := ValidateRustflagsForTier(ArchARM64, ARM64v9_5, []string{"-C", "target-feature=+" + feat})
			require.Error(t, err, "expected optional extension +%s to be rejected", feat)
		}
	})
}

func TestValidateRustflagsForTier_CodegenAliasAndUnderscores(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		arch  string
		tier  string
		flags []string
	}{
		{
			name:  "long --codegen separate arg target-cpu=native on amd64",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"--codegen", "target-cpu=native"},
		},
		{
			name:  "long --codegen= target-cpu=native on amd64",
			arch:  ArchAMD64,
			tier:  AMD64v4,
			flags: []string{"--codegen=target-cpu=native"},
		},
		{
			name:  "long --codegen= target-cpu=neoverse-n1 on arm64",
			arch:  ArchARM64,
			tier:  ARM64v8_2,
			flags: []string{"--codegen=target-cpu=neoverse-n1"},
		},
		{
			name:  "long --codegen= target-feature=+avx512f on amd64 v1",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"--codegen=target-feature=+avx512f"},
		},
		{
			name:  "long --codegen separate arg target-feature=+aes on arm64",
			arch:  ArchARM64,
			tier:  ARM64v8_0,
			flags: []string{"--codegen", "target-feature=+aes"},
		},
		{
			name:  "dangling --codegen",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"--codegen"},
		},
		{
			name:  "underscore -C target_cpu=native on amd64",
			arch:  ArchAMD64,
			tier:  AMD64v4,
			flags: []string{"-C", "target_cpu=native"},
		},
		{
			name:  "underscore -Ctarget_cpu=x86-64-v3 on amd64 v1",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"-Ctarget_cpu=x86-64-v3"},
		},
		{
			name:  "underscore -C target_feature=+avx512f on amd64 v1",
			arch:  ArchAMD64,
			tier:  AMD64v1,
			flags: []string{"-C", "target_feature=+avx512f"},
		},
		{
			name:  "underscore -Ctarget_feature=+aes on arm64",
			arch:  ArchARM64,
			tier:  ARM64v8_0,
			flags: []string{"-Ctarget_feature=+aes"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRustflagsForTier(tc.arch, tc.tier, tc.flags)
			require.Error(t, err, "expected rustflags %v to be rejected for %s/%s", tc.flags, tc.arch, tc.tier)
		})
	}

	t.Run("empty comma token in target-feature and internal arch defaults", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, ValidateRustflagsForTier(ArchAMD64, AMD64v3, []string{"-C", "target-feature=+avx2,,+fma"}))
		require.Error(t, validateTargetCPUForTier("riscv64", "v1", "generic"))
		require.Error(t, validatePositiveISAFeature("riscv64", "v1", "avx2"))
	})
}
