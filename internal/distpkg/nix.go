package distpkg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

func hexToSRI(sha256Digest string) (string, error) {
	raw, err := hex.DecodeString(sha256Digest)
	if err != nil || len(raw) != sha256ByteLen {
		return "", fmt.Errorf("invalid sha256 hex digest %q", sha256Digest)
	}
	return "sha256-" + base64.StdEncoding.EncodeToString(raw), nil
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
	return renderNixFlakeValidated(spec), nil
}

func renderNixFlakeValidated(spec ReleaseSpec) []byte {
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
          '';
          meta = with pkgs.lib; {
            description = %q;
            homepage = %q;
            license = licenses.asl20;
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
	)
	return []byte(content)
}
