#!/usr/bin/env bash
# Builds the offline install bundle of the CURRENT checkout: a tarball of the tracked files plus SHA256SUMS.
# For environments where the target machine cannot reach GitHub or `curl | bash` is not allowed
# (docs/install-environment-guide.md, "오프라인/사내망 설치 절차").
#
#   bash scripts/package_release.sh [--out DIR]        # default DIR: ./dist
#
# Run it on a machine with network access, from a clean checkout of a release tag. Then copy BOTH files to the
# target machine and:
#   sha256sum -c SHA256SUMS && tar -xzf gcp-ai-usage-caps-api-<version>.tar.gz
#   cd gcp-ai-usage-caps-api-<version> && bash scripts/install.sh --project HUB --preflight-only
# The extracted tree needs no git and no curl. The container image still has to be built (Cloud Build or local
# Docker, both pull the python base image and PyPI packages) or supplied with --image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/dist"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) [[ $# -ge 2 && -n "${2:-}" ]] || { echo "error: --out needs a directory" >&2; exit 2; }; OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done
command -v git >/dev/null || { echo "error: git is required to package a release" >&2; exit 1; }
git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || { echo "error: ${ROOT} is not a git checkout (package from a clone of the release tag)" >&2; exit 1; }
if [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]]; then
  echo "error: the checkout has uncommitted changes; package a clean release tag so the checksum matches the release" >&2
  echo "  [안내] 커밋되지 않은 변경이 있습니다. 릴리스 태그를 그대로 체크아웃한 상태에서 실행하세요." >&2
  exit 1
fi
VERSION="$(sed -n 's/^__version__ = "\([0-9A-Za-z.+-]*\)"$/\1/p' "${ROOT}/src/usage_caps_api/__init__.py" | head -1)"
[[ -n "$VERSION" ]] || { echo "error: cannot read the version from src/usage_caps_api/__init__.py" >&2; exit 1; }
NAME="gcp-ai-usage-caps-api-${VERSION}"
mkdir -p "$OUT"
OUT="$(CDPATH="" cd "$OUT" && pwd)"
git -C "$ROOT" archive --format=tar.gz --prefix="${NAME}/" -o "${OUT}/${NAME}.tar.gz" HEAD
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT" && sha256sum "${NAME}.tar.gz" >SHA256SUMS)
else
  (cd "$OUT" && shasum -a 256 "${NAME}.tar.gz" >SHA256SUMS)   # macOS
fi
echo "==> ${OUT}/${NAME}.tar.gz"
echo "==> ${OUT}/SHA256SUMS  ($(cut -c1-16 "${OUT}/SHA256SUMS")...)  commit $(git -C "$ROOT" rev-parse --short HEAD)"
echo "    대상 컴퓨터에서:  sha256sum -c SHA256SUMS && tar -xzf ${NAME}.tar.gz && cd ${NAME} && bash scripts/install.sh --project HUB --preflight-only"
