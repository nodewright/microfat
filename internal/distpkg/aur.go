package distpkg

import "fmt"

// RenderAURPKGBUILD emits a deterministic microfat-bin PKGBUILD with stripping disabled.
func RenderAURPKGBUILD(spec ReleaseSpec) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return renderAURPKGBUILDValidated(spec), nil
}

func renderAURPKGBUILDValidated(spec ReleaseSpec) []byte {
	content := fmt.Sprintf(`# Maintainer: %s
pkgname=microfat-bin
pkgver=%s
pkgrel=1
pkgdesc='%s'
arch=('x86_64' 'aarch64')
url='%s'
license=('%s')
provides=('microfat')
conflicts=('microfat')
options=('!strip' '!debug')
source_x86_64=('%s')
source_aarch64=('%s')
sha256sums_x86_64=('%s')
sha256sums_aarch64=('%s')

package() {
  install -Dm755 "${srcdir}/microfat" "${pkgdir}/usr/bin/microfat"
  install -Dm755 "${srcdir}/microfat-stub-minimal" "${pkgdir}/usr/bin/microfat-stub-minimal"
  install -Dm755 "${srcdir}/microfat-stub" "${pkgdir}/usr/bin/microfat-stub"
  install -Dm644 "${srcdir}/LICENSE" "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
`,
		spec.Maintainer,
		spec.Version,
		spec.Description,
		spec.Homepage,
		spec.License,
		ArchiveURL(spec, archAMD64),
		ArchiveURL(spec, archARM64),
		spec.AMD64SHA256,
		spec.ARM64SHA256,
	)
	return []byte(content)
}

// RenderAURSRCINFO emits the deterministic .SRCINFO companion matching RenderAURPKGBUILD.
func RenderAURSRCINFO(spec ReleaseSpec) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return renderAURSRCINFOValidated(spec), nil
}

func renderAURSRCINFOValidated(spec ReleaseSpec) []byte {
	content := fmt.Sprintf(`pkgbase = microfat-bin
	pkgdesc = %s
	pkgver = %s
	pkgrel = 1
	url = %s
	arch = x86_64
	arch = aarch64
	license = %s
	provides = microfat
	conflicts = microfat
	options = !strip
	options = !debug
	source_x86_64 = %s
	sha256sums_x86_64 = %s
	source_aarch64 = %s
	sha256sums_aarch64 = %s

pkgname = microfat-bin
`,
		spec.Description,
		spec.Version,
		spec.Homepage,
		spec.License,
		ArchiveURL(spec, archAMD64), spec.AMD64SHA256,
		ArchiveURL(spec, archARM64), spec.ARM64SHA256,
	)
	return []byte(content)
}
