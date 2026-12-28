package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/nodewright/microfat/internal/pack"
)

func printInspectBuildInfo(out io.Writer, bi *pack.BinaryBuildInfo) {
	if bi == nil {
		return
	}
	_, _ = fmt.Fprintf(out, "\nProvenance & Embedded Go BuildInfo:\n")
	_, _ = fmt.Fprintf(out, "  Binary SHA-256:  %s\n", pack.EscapeMetadata(bi.BinarySHA256))
	_, _ = fmt.Fprintf(out, "  Stub SHA-256:    %s\n", pack.EscapeMetadata(bi.Stub.SHA256))
	_, _ = fmt.Fprintf(out, "  Stub Engine:     %s\n", pack.EscapeMetadata(bi.Stub.Engine))
	if bi.Stub.Toolchain != "" {
		_, _ = fmt.Fprintf(out, "  Stub Toolchain:  %s\n", pack.EscapeMetadata(bi.Stub.Toolchain))
	}
	if bi.Stub.TargetTriple != "" {
		_, _ = fmt.Fprintf(out, "  Stub Target:     %s (baseline: %s)\n",
			pack.EscapeMetadata(bi.Stub.TargetTriple), pack.EscapeMetadata(bi.Stub.BaselineTier))
	}
	stubVersion := bi.Stub.CrateVersion
	if stubVersion == "" {
		stubVersion = bi.Stub.MainVersion
	}
	if stubVersion != "" {
		_, _ = fmt.Fprintf(out, "  Stub Version:    %s\n", pack.EscapeMetadata(stubVersion))
	}
	if bi.Stub.Commit != "" {
		_, _ = fmt.Fprintf(out, "  Stub Commit:     %s\n", pack.EscapeMetadata(bi.Stub.Commit))
	}
	if bi.Stub.MainModule != "" {
		_, _ = fmt.Fprintf(out, "  Stub Main:       %s (path: %s)\n",
			pack.EscapeMetadata(bi.Stub.MainModule), pack.EscapeMetadata(bi.Stub.MainPath))
	}
	if len(bi.Stub.RustDeps) > 0 {
		_, _ = fmt.Fprintf(out, "  Stub Cargo Crates (%d):\n", len(bi.Stub.RustDeps))
		for _, dep := range bi.Stub.RustDeps {
			printRustCrateDep(out, "    ", dep)
		}
	}
	if len(bi.Stub.GoDeps) > 0 {
		_, _ = fmt.Fprintf(out, "  Stub Go Modules (%d):\n", len(bi.Stub.GoDeps))
		for _, dep := range bi.Stub.GoDeps {
			printGoModuleDep(out, "    ", dep)
		}
	}

	_, _ = fmt.Fprintf(out, "\n  Embedded Variant BuildInfo (%d):\n", len(bi.Variants))
	for _, v := range bi.Variants {
		printVariantBuildInfo(out, v)
	}

	_, _ = fmt.Fprintf(out, "\n  Dependency Drift:\n")
	if !bi.HasDrift {
		_, _ = fmt.Fprintln(out, "    none")
		return
	}
	for _, d := range bi.DependencyDrift {
		_, _ = fmt.Fprintf(out, "    ! %s\n", pack.EscapeMetadata(d.Path))
		for _, v := range bi.Variants {
			if coord, ok := d.Variants[v.Level]; ok {
				_, _ = fmt.Fprintf(out, "        %s: %s\n", pack.EscapeMetadata(v.Level), pack.EscapeMetadata(coord))
			}
		}
	}
}

func printVariantBuildInfo(out io.Writer, v pack.VariantBuildInfo) {
	if !v.HasBuildInfo {
		unavailableMsg := "Go buildinfo: unavailable"
		if v.BuildInfoError != "" {
			unavailableMsg += " (" + pack.EscapeMetadata(v.BuildInfoError) + ")"
		}
		if v.MainModule != "" {
			rootIdent := pack.EscapeMetadata(v.MainModule)
			if v.MainVersion != "" {
				rootIdent += "@" + pack.EscapeMetadata(v.MainVersion)
			}
			_, _ = fmt.Fprintf(out, "    • %-6s %s | %s\n", pack.EscapeMetadata(v.Level), rootIdent, unavailableMsg)
		} else {
			_, _ = fmt.Fprintf(out, "    • %-6s %s\n", pack.EscapeMetadata(v.Level), unavailableMsg)
		}
	} else {
		_, _ = fmt.Fprintf(out, "    • %-6s %s | %s@%s (path: %s)",
			pack.EscapeMetadata(v.Level),
			pack.EscapeMetadata(v.GoVersion),
			pack.EscapeMetadata(v.MainModule),
			pack.EscapeMetadata(v.MainVersion),
			pack.EscapeMetadata(v.MainPath))
		if v.GOOS != "" || v.GOARCH != "" {
			_, _ = fmt.Fprintf(out, " | %s/%s", pack.EscapeMetadata(v.GOOS), pack.EscapeMetadata(v.GOARCH))
			if v.GOAMD64 != "" {
				_, _ = fmt.Fprintf(out, " (GOAMD64=%s)", pack.EscapeMetadata(v.GOAMD64))
			}
			if v.GOARM64 != "" {
				_, _ = fmt.Fprintf(out, " (GOARM64=%s)", pack.EscapeMetadata(v.GOARM64))
			}
		}
		_, _ = fmt.Fprintln(out)
		for _, dep := range v.Deps {
			printGoModuleDep(out, "        ", dep)
		}
	}
	if v.FDOPackage != nil {
		fields := []string{v.FDOPackage.Type, v.FDOPackage.Name, v.FDOPackage.Version}
		parts := make([]string, 0, len(fields))
		for _, field := range fields {
			if field != "" {
				parts = append(parts, pack.EscapeMetadata(field))
			}
		}
		_, _ = fmt.Fprintf(out, "        FDO package: %s\n", strings.Join(parts, " "))
	} else if v.FDOPackageError != "" {
		_, _ = fmt.Fprintf(out, "        FDO package: error (%s)\n", pack.EscapeMetadata(v.FDOPackageError))
	}
	if v.HasRustDeps {
		_, _ = fmt.Fprintf(out, "        Cargo Crates (%d):\n", len(v.RustDeps))
		for _, dep := range v.RustDeps {
			printRustCrateDep(out, "          ", dep)
		}
	} else if v.RustDepsError != "" {
		_, _ = fmt.Fprintf(out, "        Cargo Crates: error (%s)\n", pack.EscapeMetadata(v.RustDepsError))
	}
}

func printRustCrateDep(out io.Writer, indent string, dep pack.CrateDep) {
	_, _ = fmt.Fprintf(out, "%s- %s@%s", indent, pack.EscapeMetadata(dep.Name), pack.EscapeMetadata(dep.Version))
	if dep.Source != "" || dep.Kind != "" {
		var attrs []string
		if dep.Source != "" {
			attrs = append(attrs, "source="+pack.EscapeMetadata(dep.Source))
		}
		if dep.Kind != "" {
			attrs = append(attrs, "kind="+pack.EscapeMetadata(dep.Kind))
		}
		_, _ = fmt.Fprintf(out, " (%s)", strings.Join(attrs, ", "))
	}
	_, _ = fmt.Fprintln(out)
}

func printGoModuleDep(out io.Writer, indent string, dep pack.ModuleDep) {
	if dep.ReplacePath != "" {
		_, _ = fmt.Fprintf(out, "%s- %s@%s => %s@%s\n",
			indent,
			pack.EscapeMetadata(dep.Path),
			pack.EscapeMetadata(dep.Version),
			pack.EscapeMetadata(dep.ReplacePath),
			pack.EscapeMetadata(dep.ReplaceVer))
		return
	}
	_, _ = fmt.Fprintf(out, "%s- %s@%s\n",
		indent,
		pack.EscapeMetadata(dep.Path),
		pack.EscapeMetadata(dep.Version))
}
