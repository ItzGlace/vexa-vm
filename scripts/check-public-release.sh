#!/usr/bin/env bash
set -Eeuo pipefail

readonly PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_ROOT}"

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  mapfile -t files < <(git ls-files)
else
  mapfile -t files < <(find . -type f \
    ! -path './node_modules/*' ! -path './target/*' ! -path './guest-tools/target/*' \
    ! -path './.git/*' ! -path './dist/*' ! -path './tmp/*' \
    ! -path '*/__pycache__/*' ! -name 'kvm.zip' -print)
fi
[[ "${#files[@]}" -gt 0 ]] || { printf 'no public files found\n' >&2; exit 1; }

customer_marker="$(printf '%s%s' 'iran' 'monitor')"
production_prefix="$(printf '%s%s' '94.' '182.')"
legacy_prefix="$(printf '%s%s' '185.' '239.')"
# Only the public iMonitor project URL and its exact guest installation
# markers are permitted. Check remaining text on those same lines too.
ordinary=()
for file in "${files[@]}"; do
  case "${file#./}" in
    src/services/catalog/imonitor.sh|src/services/catalog/panels.rs|docs/CATALOG.md|docs/CATALOG-PANELS.md|docs/APPLICATION-ICONS.md)
      filter="s|https://github[.]com/${customer_marker}/imonitor/||g"
      if [[ "${file#./}" == src/services/catalog/imonitor.sh ]]; then
        filter+=";s|/opt/${customer_marker}-node||g;s|/etc/init.d/${customer_marker}-node||g"
        filter+=";s|/var/www/${customer_marker}/node_runtime||g;s|${customer_marker}-node[.]service||g"
      fi
      if sed -e "$filter" "$file" | rg -qiF -- "$customer_marker"; then
        printf 'unexpected customer marker in %s\n' "$file" >&2
        exit 1
      fi
      ;;
    *) ordinary+=("$file") ;;
  esac
done
if printf '%s\0' "${ordinary[@]}" | xargs -0 rg -n -i --fixed-strings -- "$customer_marker"; then
  printf 'public source contains a forbidden customer marker\n' >&2
  exit 1
fi
for pattern in "${production_prefix}" "${legacy_prefix}"; do
  if printf '%s\0' "${files[@]}" | xargs -0 rg -n -i --fixed-strings -- "${pattern}"; then
    printf 'public source contains a forbidden customer or production marker\n' >&2
    exit 1
  fi
done

if printf '%s\0' "${files[@]}" | xargs -0 rg -n \
  -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{30,}'; then
  printf 'public source contains material resembling a private key or access token\n' >&2
  exit 1
fi

for file in "${files[@]}"; do
  case "${file}" in
    *.db|*.db-shm|*.db-wal|*.pem|*.p12|*.pfx|*.key|.env)
      printf 'forbidden generated or secret-bearing file: %s\n' "${file}" >&2
      exit 1
      ;;
  esac
done

printf 'public release scan passed for %s files\n' "${#files[@]}"
