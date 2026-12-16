# Source from disposable Ubuntu CI jobs only. Reuse the runner's Ubuntu
# mirror, suites and keyring, without consulting unrelated vendor feeds.
ci_ubuntu_apt_options() {
  local apt_dir=${1:-/etc/apt} sources
  sources="$apt_dir/sources.list.d/ubuntu.sources"
  if [[ ! -s $sources ]]; then
    sources="$apt_dir/sources.list"
    if ! grep -Eq '^[[:space:]]*deb[[:space:]]+' "$sources" 2>/dev/null; then
      echo 'CI_UBUNTU_APT_SOURCES_MISSING=yes' >&2
      return 1
    fi
  fi
  # Use identical sources for update, package lookup and install. Preserve
  # unrelated package indexes and avoid reading a shared binary cache.
  ci_apt_opts=(
    -o "Dir::Etc::sourcelist=$sources"
    -o Dir::Etc::sourceparts=-
    -o APT::Get::List-Cleanup=false
    -o Dir::Cache::pkgcache=
    -o Dir::Cache::srcpkgcache=
    -o APT::Update::Error-Mode=any
    -o Acquire::Retries=2
  )
}
