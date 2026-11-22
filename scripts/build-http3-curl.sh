#!/usr/bin/env bash
set -Eeuo pipefail

version=8.23.0
sha256=8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5
prefix=
cache=
work_dir=

fail() {
    printf 'saslik-http3-curl: %s\n' "$*" >&2
    exit 1
}

while (($#)); do
    case $1 in
        --prefix) prefix=${2:?}; shift 2 ;;
        --cache) cache=${2:?}; shift 2 ;;
        --work-dir) work_dir=${2:?}; shift 2 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ -n $prefix ]] || fail 'missing --prefix'
command -v cmake >/dev/null || fail 'cmake is missing'
command -v ninja >/dev/null || fail 'ninja is missing'
command -v pkg-config >/dev/null || fail 'pkg-config is missing'
command -v curl >/dev/null || fail 'bootstrap curl is missing'
for module in openssl libngtcp2 libngtcp2_crypto_ossl libnghttp3 libnghttp2; do
    pkg-config --exists "$module" || fail "development dependency is missing: $module"
done

cache=${cache:-${XDG_CACHE_HOME:-$HOME/.cache}/saslik/http3-curl}
archive="$cache/curl-$version.tar.xz"
mkdir -p "$cache"
if [[ ! -f $archive ]] || ! printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --status; then
    temporary="$archive.part.$$"
    trap 'rm -f -- "$temporary"' EXIT
    curl --fail --location --silent --show-error \
        "https://curl.se/download/curl-$version.tar.xz" --output "$temporary"
    printf '%s  %s\n' "$sha256" "$temporary" | sha256sum --check --status || \
        fail 'downloaded curl archive has an unexpected checksum'
    mv -- "$temporary" "$archive"
    trap - EXIT
fi

if [[ -z $work_dir ]]; then
    work_dir=$(mktemp -d "${TMPDIR:-/tmp}/saslik-http3-curl.XXXXXX")
    cleanup_work=1
else
    mkdir -p "$work_dir"
    cleanup_work=0
fi
source_dir="$work_dir/source"
build_dir="$work_dir/build"
rm -rf -- "$source_dir" "$build_dir"
mkdir -p "$source_dir"
tar -C "$source_dir" --strip-components=1 -xf "$archive"

cmake -S "$source_dir" -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_INSTALL_RPATH='$ORIGIN/../lib' \
    -DBUILD_CURL_EXE=ON \
    -DBUILD_SHARED_LIBS=ON \
    -DBUILD_TESTING=OFF \
    -DBUILD_LIBCURL_DOCS=OFF \
    -DBUILD_MISC_DOCS=OFF \
    -DCURL_USE_OPENSSL=ON \
    -DUSE_NGTCP2=ON \
    -DCURL_DISABLE_LDAP=ON \
    -DCURL_DISABLE_LDAPS=ON
cmake --build "$build_dir" --parallel
cmake --install "$build_dir"

"$prefix/bin/curl" --version | grep -q 'HTTP3' || fail 'built curl does not advertise HTTP3'
if ((cleanup_work)); then
    rm -rf -- "$work_dir"
fi
printf 'HTTP/3 curl %s installed in %s\n' "$version" "$prefix"
