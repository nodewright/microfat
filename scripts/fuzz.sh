#!/usr/bin/env bash
# Preserve the full bounded fuzz target set in a sequential, fail-fast invocation.
set -euo pipefail
IFS=$'\n\t'
GO="${GO:-go}"
FUZZTIME="${FUZZTIME:-5s}"
FUZZ_PACKAGE="${FUZZ_PACKAGE:-}"
matched=0
while IFS=' ' read -r package target; do
    if [[ -n "${FUZZ_PACKAGE}" && "${package}" != "${FUZZ_PACKAGE}" ]]; then
        continue
    fi
    matched=$((matched + 1))
    "${GO}" test "-fuzz=^${target}$" "-fuzztime=${FUZZTIME}" "./internal/${package}"
done <<'TARGETS'
format FuzzUnmarshalBinaryIndex
format FuzzUnmarshalV3Index
format FuzzReadTrailer
format FuzzReadTrailerAndIndex
format FuzzElfFilterRoundTrip
codec FuzzDecompressZstd
codec FuzzDecompressLZ4
codec FuzzDecompressZstdDict
codec FuzzTrainDictionary
codec FuzzDecompressNone
codec FuzzRoundTripZstd
codec FuzzRoundTripLZ4
cgroup FuzzCalculateGOMEMLIMIT
cgroup FuzzCalculateGOMAXPROCS
cgroup FuzzParseGCProfile
cgroup FuzzParseByteSize
cgroup FuzzReadLimitsFrom
cgroup FuzzResolveTuningPlan
microarch FuzzVariantLevelParsing
pack FuzzValidateELFBinary
pack FuzzVerifyBinary
pack FuzzInspectELFABI
pack FuzzParseCargoAuditableDepV0
pack FuzzParseFDOPackageNote
TARGETS
if ((matched == 0)); then
    echo "no fuzz targets matched FUZZ_PACKAGE='${FUZZ_PACKAGE}'" >&2
    exit 1
fi
