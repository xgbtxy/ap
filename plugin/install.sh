#!/usr/bin/env sh
set -eu

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--dry-run]" >&2
      exit 1
      ;;
  esac
done

PLUGIN_SRC="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PLUGIN_DEST="${HOME}/.gemini/config/plugins/agent-primitives"

echo "[ap-plugin] Source: ${PLUGIN_SRC}"
echo "[ap-plugin] Target: ${PLUGIN_DEST}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[ap-plugin] DryRun: would copy plugin bundle to ${PLUGIN_DEST}"
else
  mkdir -p "$(dirname -- "$PLUGIN_DEST")"
  rm -rf "$PLUGIN_DEST"
  cp -R "$PLUGIN_SRC" "$PLUGIN_DEST"
  echo "[ap-plugin] Installed to ${PLUGIN_DEST}"
fi

if command -v agy >/dev/null 2>&1; then
  TARGET_TO_VALIDATE="$PLUGIN_DEST"
  if [ "$DRY_RUN" -eq 1 ]; then
    TARGET_TO_VALIDATE="$PLUGIN_SRC"
  fi
  echo "[ap-plugin] Validating with agy plugin validate --strict ..."
  agy plugin validate "$TARGET_TO_VALIDATE" --strict
else
  echo "[ap-plugin] 'agy' not found on PATH; skipping strict validation."
fi
