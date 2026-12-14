#!/usr/bin/env bash
# One package/profile contract for local tests and CI. GO is supplied by Taskfile.yml.
set -euo pipefail
IFS=$'\n\t'

: "${GO:=go}" "${TEST_ARTIFACT_DIR:=.work/tests}" "${COVERAGE_FILE:=coverage.out}"
: "${SHARD_INDEX:=0}" "${SHARD_TOTAL:=1}" "${SHARD_ATTEMPT:=1}" "${SHARD_RUN_ID:=local}"
mkdir -p "${TEST_ARTIFACT_DIR}"
case "${1:-test}" in
    test|coverage|coverage-unit|coverage-unit-shard) ;;
    *) echo 'usage: test-profiles.sh test|coverage|coverage-unit|coverage-unit-shard' >&2; exit 1 ;;
esac
test_packages=(./... ./tests/e2e/testdata/mount_runner)
if [[ "${1:-test}" == coverage-unit || "${1:-test}" == coverage-unit-shard ]]; then
    # Keep the full production statement universe while staging black-box tests later.
    test_packages=(. ./cmd/... ./internal/... ./runtimeinit/... ./runtimeinfo/... ./benchmarks/... ./tests/e2e/testdata/mount_runner)
fi
coverpkg_list=".,./cmd/...,./internal/...,./runtimeinit/...,./runtimeinfo/...,./benchmarks/..."

run_tests() {
    local junit_file="${1}"
    shift
    if command -v gotestsum >/dev/null 2>&1; then
        local go_bin
        local go_dir
        go_bin="$(command -v "${GO}")"
        go_dir="$(dirname "${go_bin}")"
        PATH="${go_dir}:${PATH}" gotestsum \
            --junitfile "${junit_file}" --format pkgname -- "$@"
    else
        "${GO}" test "$@"
    fi
}

case "${1:-test}" in
    coverage|coverage-unit)
        "${GO}" test ./internal/coveragegate ./internal/cmd/coverage
        run_tests "${TEST_ARTIFACT_DIR}/junit-default.xml" -race -timeout="${GO_TEST_TIMEOUT:-15m}" \
            -covermode=atomic -coverprofile="${TEST_ARTIFACT_DIR}/default.out" \
            -coverpkg="${coverpkg_list}" "${test_packages[@]}"
        "${GO}" run ./internal/cmd/coverage "${COVERAGE_FILE}" "${TEST_ARTIFACT_DIR}/default.out"
        ;;
    coverage-unit-shard)
        shard_idx="${2:-${SHARD_INDEX}}"
        shard_tot="${3:-${SHARD_TOTAL}}"
        shard_att="${4:-${SHARD_ATTEMPT}}"
        shard_run="${5:-${SHARD_RUN_ID}}"
        shard_out_dir="${TEST_ARTIFACT_DIR}/unit-coverage-shard-${shard_idx}-${shard_run}-${shard_att}"
        mkdir -p "${shard_out_dir}"
        if [[ "${shard_idx}" == "0" ]]; then
            "${GO}" test ./internal/coveragegate ./internal/cmd/coverage
        fi
        all_unit_list="$("${GO}" list "${test_packages[@]}")"
        mapfile -t all_unit_packages <<< "${all_unit_list}"
        shard_list="$("${GO}" run ./internal/cmd/coverage shard --index="${shard_idx}" --total="${shard_tot}" "${all_unit_packages[@]}")"
        mapfile -t shard_packages <<< "${shard_list}"
        if [[ "${#shard_packages[@]}" -eq 0 ]]; then
            echo "Shard ${shard_idx}/${shard_tot} resolved zero packages" >&2
            exit 1
        fi
        run_tests "${shard_out_dir}/junit.xml" -race -timeout="${GO_TEST_TIMEOUT:-15m}" \
            -covermode=atomic -coverprofile="${shard_out_dir}/default.out" \
            -coverpkg="${coverpkg_list}" "${shard_packages[@]}"
        ;;
    test)
        run_tests "${TEST_ARTIFACT_DIR}/junit-default.xml" -race "${test_packages[@]}"
        ;;
esac
