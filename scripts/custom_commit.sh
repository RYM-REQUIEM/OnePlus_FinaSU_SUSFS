#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Чтение пользовательских коммитов из configs/config
#
# Использование:
#   custom_commit.sh enabled      # код возврата 0, если custom=true, иначе 1
#   custom_commit.sh get <key>    # вывести закреплённый commit hash для <key>
#
# <key> — имя ветки SUSFS (например, gki-android14-6.1)
# Документация: configs/config в корне репозитория
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="${CUSTOM_COMMIT_CONFIG:-$REPO_ROOT/configs/config}"

read_value() {
  local key="$1"
  [ -f "$CONFIG_FILE" ] || return 0
  awk -v k="$key" '
    {
      sub(/[[:space:]]*#.*/, "")
      n = index($0, "=")
      if (n > 1 && substr($0, 1, n - 1) == k) {
        v = substr($0, n + 1)
        gsub(/[[:space:]\r]/, "", v)
        out = v
      }
    }
    END { printf "%s", out }
  ' "$CONFIG_FILE"
}

case "${1:-}" in
  enabled)
    [ "$(read_value custom)" = "true" ]
    ;;
  get)
    key="${2:-}"
    if [ -z "$key" ]; then
      echo "usage: $0 get <key>" >&2
      exit 1
    fi
    value="$(read_value "$key")"
    [ -n "$value" ] || exit 0
    value="${value,,}"
    if [[ ! "$value" =~ ^[0-9a-f]{40}$ ]]; then
      echo "::error::configs/config: значение для '$key' не является 40-символьным commit hash: $value" >&2
      exit 1
    fi
    printf '%s\n' "$value"
    ;;
  *)
    echo "usage: $0 {enabled|get <key>}" >&2
    exit 1
    ;;
esac
