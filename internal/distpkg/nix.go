package distpkg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

var nixLicenseMap = map[string]string{
	"Apache-2.0":        "asl20",
	"MIT":               "mit",
	"BSD-3-Clause":      "bsd3",
	"BSD-2-Clause":      "bsd2",
	"0BSD":              "bsd0",
	"ISC":               "isc",
	"MPL-2.0":           "mpl20",
	"GPL-2.0-only":      "gpl2Only",
	"GPL-2.0-or-later":  "gpl2Plus",
	"GPL-3.0-only":      "gpl3Only",
	"GPL-3.0-or-later":  "gpl3Plus",
	"LGPL-2.1-only":     "lgpl21Only",
	"LGPL-2.1-or-later": "lgpl21Plus",
	"LGPL-3.0-only":     "lgpl3Only",
	"LGPL-3.0-or-later": "lgpl3Plus",
	"AGPL-3.0-only":     "agpl3Only",
	"AGPL-3.0-or-later": "agpl3Plus",
	"BSL-1.0":           "boost",
	"CC0-1.0":           "cc0",
	"Unlicense":         "unlicense",
	"Zlib":              "zlib",
}

func nixLicenseAttr(spdxID string) (string, error) {
	attr, ok := nixLicenseMap[spdxID]
	if !ok {
		return "", fmt.Errorf("unsupported Nix SPDX license %q", spdxID)
	}
	return attr, nil
}

func sriFromValidatedHex(sha256Digest string) string {
	raw, _ := hex.DecodeString(sha256Digest)
	return "sha256-" + base64.StdEncoding.EncodeToString(raw)
}

// RenderNixFlake emits a deterministic Nix flake pinning immutable release archives with SRI hashes
// and disabling binary stripping/ELF patching so appended fat-binary payloads remain intact.
func RenderNixFlake(spec ReleaseSpec) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return renderNixFlakeValidated(spec)
}

func renderNixFlakeValidated(spec ReleaseSpec) ([]byte, error) {
	licenseAttr, err := nixLicenseAttr(spec.License)
	if err != nil {
		return nil, err
	}
	return renderNixFlakeWithLicense(spec, licenseAttr), nil
}

func renderNixFlakeWithLicense(spec ReleaseSpec, licenseAttr string) []byte {
	sriAMD64 := sriFromValidatedHex(spec.AMD64SHA256)
	sriARM64 := sriFromValidatedHex(spec.ARM64SHA256)

	content := fmt.Sprintf(`{
  description = %q;

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      version = %q;
      sources = {
        x86_64-linux = {
          url = %q;
          hash = %q;
        };
        aarch64-linux = {
          url = %q;
          hash = %q;
        };
      };
      mkMicrofat = system:
        let
          pkgs = import nixpkgs { inherit system; };
          srcInfo = sources.${system};
        in
        pkgs.stdenvNoCC.mkDerivation {
          pname = "microfat";
          inherit version;
          src = pkgs.fetchurl {
            url = srcInfo.url;
            hash = srcInfo.hash;
          };
          sourceRoot = ".";
          dontStrip = true;
          dontPatchELF = true;
          installPhase = ''
            mkdir -p $out/bin
            install -m 0755 microfat $out/bin/microfat
            install -m 0755 microfat-stub-minimal $out/bin/microfat-stub-minimal
            install -m 0755 microfat-stub $out/bin/microfat-stub
            install -Dm644 LICENSE $out/share/licenses/microfat/LICENSE
          '';
          meta = with pkgs.lib; {
            description = %q;
            homepage = %q;
            license = licenses.%s;
            platforms = [ "x86_64-linux" "aarch64-linux" ];
            mainProgram = "microfat";
          };
        };
    in
    {
      packages = builtins.mapAttrs (system: _: {
        default = mkMicrofat system;
        microfat = mkMicrofat system;
      }) sources;
    };
}
`,
		spec.Description,
		spec.Version,
		ArchiveURL(spec, archAMD64), sriAMD64,
		ArchiveURL(spec, archARM64), sriARM64,
		spec.Description,
		spec.Homepage,
		licenseAttr,
	)
	return []byte(content)
}
