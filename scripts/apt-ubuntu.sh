#!/usr/bin/env bash
# Run APT operations against official Ubuntu sources only, ignoring third-party runner repos.
set -euo pipefail
IFS=$'\n\t'

usage() {
    printf 'usage: apt-ubuntu.sh {update|install <pkg>...|download <pkg>...|apt-cache <args>...}\n' >&2
}

run_privileged() {
    if [[ "${EUID}" -eq 0 ]]; then
        "$@"
    else
        sudo -n "$@"
    fi
}

cmd="${1:-}"
if [[ -z "${cmd}" ]]; then
    usage
    exit 2
fi
shift

case "${cmd}" in
    update)
        if [[ "$#" -ne 0 ]]; then
            usage
            exit 2
        fi
        ;;
    install | download | apt-cache)
        if [[ "$#" -eq 0 ]]; then
            usage
            exit 2
        fi
        ;;
    *)
        usage
        exit 2
        ;;
esac

apt_etc="${MICROFAT_APT_ETC_DIR:-/etc/apt}"
apt_dir=$(mktemp -d "${TMPDIR:-/tmp}/microfat-apt-XXXXXX")
trap 'rm -rf -- "${apt_dir}"' EXIT
chmod 0755 "${apt_dir}"
mkdir -p -- "${apt_dir}/sources.list.d"
chmod 0755 "${apt_dir}/sources.list.d"
: > "${apt_dir}/sources.list"
chmod 0644 "${apt_dir}/sources.list"

if [[ -s "${apt_etc}/sources.list.d/ubuntu.sources" ]]; then
    cp -- "${apt_etc}/sources.list.d/ubuntu.sources" "${apt_dir}/sources.list.d/ubuntu.sources"
    chmod 0644 "${apt_dir}/sources.list.d/ubuntu.sources"
elif [[ -s "${apt_etc}/sources.list" ]]; then
    cp -- "${apt_etc}/sources.list" "${apt_dir}/sources.list"
    chmod 0644 "${apt_dir}/sources.list"
else
    printf 'Missing official Ubuntu APT sources in %s\n' "${apt_etc}" >&2
    exit 1
fi

apt_opts=(
    -o "Dir::Etc::sourcelist=${apt_dir}/sources.list"
    -o "Dir::Etc::sourceparts=${apt_dir}/sources.list.d"
)
apt_get_opts=(
    "${apt_opts[@]}"
    -o Acquire::AllowInsecureRepositories=false
    -o APT::Get::AllowUnauthenticated=false
    -o Acquire::Retries=3
)

case "${cmd}" in
    update)
        run_privileged apt-get "${apt_get_opts[@]}" -o APT::Get::List-Cleanup=false update
        ;;
    install)
        run_privileged apt-get "${apt_get_opts[@]}" -o APT::Get::List-Cleanup=false update
        run_privileged env DEBIAN_FRONTEND=noninteractive apt-get "${apt_get_opts[@]}" install --yes --no-install-recommends "$@"
        ;;
    download)
        apt-get "${apt_get_opts[@]}" download "$@"
        ;;
    apt-cache)
        apt-cache "${apt_opts[@]}" "$@"
        ;;
    *)
        usage
        exit 2
        ;;
esac
