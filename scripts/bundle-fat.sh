#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
shopt -s inherit_errexit

COLOR_ENABLED="${COLOR:-1}"
if [[ -n "${NO_COLOR:-}" || "${COLOR_ENABLED}" == "0" || "${COLOR_ENABLED}" == "false" || ! -t 1 ]]; then
    SYM_OK="[OK]"
else
    SYM_OK="✔"
fi

resolve_variant() {
    local p
    for p in "$@"; do
        if [[ -f "${p}" ]]; then
            printf '%s\n' "${p}"
            return 0
        fi
    done
    echo "ERROR: Missing required build artifact. None of the following paths exist: ${*}" >&2
    return 1
}

COMPLETE_PATH=''
if [[ "${1:-}" == '--complete' ]]; then
    if [[ "$#" -lt 2 || -z "${2}" ]]; then
        echo 'ERROR: --complete requires ARTIFACT_PATH [COMMIT] [EPOCH]' >&2
        exit 2
    fi
    COMPLETE_PATH="${2}"
    shift 2
fi

if [[ -n "${COMPLETE_PATH}" ]]; then
    mkdir -p dist
    exec 9>dist/.bundle-fat.lock
    flock -x 9
    if [[ ! -f "${COMPLETE_PATH}" ]]; then
        echo "ERROR: Completed build artifact does not exist: ${COMPLETE_PATH}" >&2
        exit 1
    fi
    : > "${COMPLETE_PATH}.ready"
    ready_groups=(
        "dist/microfat-amd64_linux_amd64_v1/microfat.ready|dist/microfat-amd64_linux_amd64/microfat.ready"
        "dist/microfat-amd64_linux_amd64_v2/microfat.ready"
        "dist/microfat-amd64_linux_amd64_v3/microfat.ready"
        "dist/microfat-amd64_linux_amd64_v4/microfat.ready"
        "dist/microfat-arm64-v8.0_linux_arm64_v8.0/microfat.ready|dist/microfat-arm64-v8.0_linux_arm64/microfat.ready"
        "dist/microfat-arm64-v8.2_linux_arm64_v8.2/microfat.ready|dist/microfat-arm64-v8.2_linux_arm64/microfat.ready"
        "dist/microfat-arm64-v9.0_linux_arm64_v9.0/microfat.ready|dist/microfat-arm64-v9.0_linux_arm64/microfat.ready"
    )
    all_ready=1
    for group in "${ready_groups[@]}"; do
        found=0
        IFS='|' read -r -a candidates <<< "${group}"
        for candidate in "${candidates[@]}"; do
            if [[ -f "${candidate}" ]]; then
                found=1
                break
            fi
        done
        if [[ "${found}" -eq 0 ]]; then
            all_ready=0
            break
        fi
    done
    if [[ "${all_ready}" -eq 0 ]]; then
        exec 9>&-
        exit 0
    fi
    rm -f -- dist/*/*.ready
    exec 9>&-
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
RELEASE_COMMIT="${1:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
RELEASE_EPOCH="${2:-${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}}"
export SOURCE_DATE_EPOCH="${RELEASE_EPOCH}"

echo "==> Building static musl Rust launcher stubs for amd64 and arm64..."
STUB_AMD64="dist/microfat-stub-amd64_linux_amd64_v1/microfat-stub"
STUB_MIN_AMD64="dist/microfat-stub-minimal-amd64_linux_amd64_v1/microfat-stub-minimal"
STUB_ARM64="dist/microfat-stub-arm64_linux_arm64_v8.0/microfat-stub"
STUB_MIN_ARM64="dist/microfat-stub-minimal-arm64_linux_arm64_v8.0/microfat-stub-minimal"

bash "${SCRIPT_DIR}/build-rust-stubs.sh" amd64 "${STUB_AMD64}" "${STUB_MIN_AMD64}" "${RELEASE_COMMIT}"
bash "${SCRIPT_DIR}/build-rust-stubs.sh" arm64 "${STUB_ARM64}" "${STUB_MIN_ARM64}" "${RELEASE_COMMIT}"

# 1. AMD64 Fat Binary Assembly
V1=$(resolve_variant "dist/microfat-amd64_linux_amd64_v1/microfat" "dist/microfat-amd64_linux_amd64/microfat")
V2=$(resolve_variant "dist/microfat-amd64_linux_amd64_v2/microfat")
V3=$(resolve_variant "dist/microfat-amd64_linux_amd64_v3/microfat")
V4=$(resolve_variant "dist/microfat-amd64_linux_amd64_v4/microfat")
OUT_AMD64="dist/microfat_linux_amd64_fat"

if [[ -n "${V1}" && -n "${V2}" && -n "${V3}" && -n "${V4}" && -n "${STUB_AMD64}" ]]; then
    echo "==> Bundling microfat AMD64 universal fat binary using GoReleaser-built variants..."
    go run ./cmd/microfat pack --stub "${STUB_AMD64}" --arch amd64 -v v1="${V1}" -v v2="${V2}" -v v3="${V3}" -v v4="${V4}" -o "${OUT_AMD64}"
    chmod 0755 -- "${OUT_AMD64}"
    touch -d "@${SOURCE_DATE_EPOCH}" -- "${OUT_AMD64}"
    
    host_arch="$(uname -m)"
    if [[ "${host_arch}" == "x86_64" ]]; then
        echo "==> Running smoke test suite on self-bundled AMD64 fat binary..."
        "${OUT_AMD64}" --help > /dev/null
        "${OUT_AMD64}" detect
        "${OUT_AMD64}" inspect "${OUT_AMD64}"
        "${OUT_AMD64}" verify "${OUT_AMD64}"
    fi
    echo "${SYM_OK} Microfat AMD64 universal fat binary successfully bundled: ${OUT_AMD64}"
else
    echo "ERROR: Missing required AMD64 build artifacts" >&2
    exit 1
fi

# 2. ARM64 Fat Binary Assembly
ARM_V80=$(resolve_variant "dist/microfat-arm64-v8.0_linux_arm64_v8.0/microfat" "dist/microfat-arm64-v8.0_linux_arm64/microfat")
ARM_V82=$(resolve_variant "dist/microfat-arm64-v8.2_linux_arm64_v8.2/microfat" "dist/microfat-arm64-v8.2_linux_arm64/microfat")
ARM_V90=$(resolve_variant "dist/microfat-arm64-v9.0_linux_arm64_v9.0/microfat" "dist/microfat-arm64-v9.0_linux_arm64/microfat")
OUT_ARM64="dist/microfat_linux_arm64_fat"

if [[ -n "${ARM_V80}" && -n "${ARM_V82}" && -n "${ARM_V90}" && -n "${STUB_ARM64}" ]]; then
    echo "==> Bundling microfat ARM64 universal fat binary using GoReleaser-built variants..."
    go run ./cmd/microfat pack --stub "${STUB_ARM64}" --arch arm64 -v v8.0="${ARM_V80}" -v v8.2="${ARM_V82}" -v v9.0="${ARM_V90}" -o "${OUT_ARM64}"
    chmod 0755 -- "${OUT_ARM64}"
    touch -d "@${SOURCE_DATE_EPOCH}" -- "${OUT_ARM64}"
    
    host_arch="$(uname -m)"
    if [[ "${host_arch}" == "aarch64" ]]; then
        echo "==> Running smoke test suite on self-bundled ARM64 fat binary..."
        "${OUT_ARM64}" --help > /dev/null
        "${OUT_ARM64}" detect
        "${OUT_ARM64}" inspect "${OUT_ARM64}"
        "${OUT_ARM64}" verify "${OUT_ARM64}"
    fi
    echo "${SYM_OK} Microfat ARM64 universal fat binary successfully bundled: ${OUT_ARM64}"
else
    echo "ERROR: Missing required ARM64 build artifacts" >&2
    exit 1
fi

rm -f -- dist/*/*.ready
