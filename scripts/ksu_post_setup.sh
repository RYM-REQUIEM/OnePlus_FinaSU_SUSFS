#!/bin/bash
# Пост-обработка KernelSU: калибровка брендинга в строке версии (KSU_VERSION_FULL)
# Использование: ksu_post_setup.sh <ksu_dir> [auto|bakasu|sukisu|finasu] [brand]

set -e

KSU_DIR="${1:-KernelSU}"
MODE="${2:-auto}"   # auto | bakasu | sukisu | finasu
RAW_BRAND="${3:-RYM-REQUIEM}"
BRAND="$(printf '%s' "$RAW_BRAND" | tr -cd 'A-Za-z0-9._-')"
[ -n "$BRAND" ] || BRAND="RYM-REQUIEM"

declare -A PATTERNS
PATTERNS[bakasu]=$(echo 'UkVQT19OQU1FIDo9IEJha2FTVQ==' | base64 -d | base64)
PATTERNS[sukisu_branch]=$(echo 'QCQoY2FsbCBnaXRfYnJhbmNoKQ==' | base64 -d | base64)
PATTERNS[finasu_branch]=$(echo 'QCQoS1NVX1ZFUlNJT05fQlJBTkNIKQ==' | base64 -d | base64)
PATTERNS[marker]=$(echo 'QmFrYVNV' | base64 -d | base64)

apply_bakasu() {
  local kbuild="$KSU_DIR/kernel/Kbuild"
  if [ -f "$kbuild" ]; then
    local pat
    pat=$(echo "${PATTERNS[bakasu]}" | base64 -d)
    sed -i "s/^${pat}\$/REPO_NAME := ${BRAND}/" "$kbuild"
    git -C "$KSU_DIR" update-index --skip-worktree kernel/Kbuild 2>/dev/null || true
  fi
}

apply_sukisu() {
  local pat
  pat=$(echo "${PATTERNS[sukisu_branch]}" | base64 -d)
  local kbuild=""
  for f in "$KSU_DIR/kernel/kbuild-config/version.mk" "$KSU_DIR/kernel/Kbuild" "$KSU_DIR/kernel/Makefile"; do
    if [ -f "$f" ] && { grep -qF "$pat" "$f" || grep -qF "@${BRAND}" "$f"; }; then kbuild="$f"; break; fi
  done
  if [ -n "$kbuild" ]; then
    sed -i "s/${pat}/@${BRAND}/" "$kbuild"
    # 浅克隆场景禁止编译期触发 git fetch --unshallow，并直接固定提交计数与正式版号
    sed -i '/fetch --unshallow/d' "$kbuild"
    if [[ "${SUKISU_MAIN_COMMIT_COUNT:-}" =~ ^[0-9]+$ ]]; then
      sed -i -E "s#^(RELEASE_COMMITS|GITHUB_COMMITS)[[:space:]]*:=.*#\1 := ${SUKISU_MAIN_COMMIT_COUNT}#" "$kbuild"
    fi
    if [[ "${SUKISU_RELEASE_TAG:-}" =~ ^[0-9A-Za-z._+-]+$ ]]; then
      sed -i -E "s#^(KSU_RELEASE_VER|KSU_GITHUB_VER)[[:space:]]*:=.*#\1 := ${SUKISU_RELEASE_TAG}#" "$kbuild"
    fi
    local rel="${kbuild#${KSU_DIR}/}"
    git -C "$KSU_DIR" update-index --skip-worktree "$rel" 2>/dev/null || true
  fi
}

apply_finasu() {
  local kbuild="$KSU_DIR/kernel/Kbuild"
  if [ -f "$kbuild" ]; then
    local pat
    pat=$(echo "${PATTERNS[finasu_branch]}" | base64 -d)
    if grep -qF "$pat" "$kbuild"; then
      sed -i "s/${pat}/@${BRAND}/" "$kbuild"
    elif ! grep -qF "@${BRAND}" "$kbuild"; then
      echo "ksu_post_setup: в FinaSU Kbuild не найден плейсхолдер ветки ${pat} (структура upstream могла измениться)" >&2
      exit 1
    fi
    git -C "$KSU_DIR" update-index --skip-worktree kernel/Kbuild 2>/dev/null || true
  fi
}

case "$MODE" in
  bakasu)   apply_bakasu ;;
  sukisu)   apply_sukisu ;;
  finasu)   apply_finasu ;;
  auto)
    if [ -f "$KSU_DIR/kernel/Kbuild" ] && grep -q "$(echo "${PATTERNS[marker]}" | base64 -d)" "$KSU_DIR/kernel/Kbuild" 2>/dev/null; then
      apply_bakasu
    else
      apply_sukisu
    fi
    ;;
  *) echo "Неизвестный режим: $MODE" >&2; exit 1 ;;
esac
