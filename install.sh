#!/usr/bin/env bash
# aioc — bootstrap for the container (Debian/Ubuntu, as root).
# Downloads the repo into /opt/aioc and launches the installer. Only curl is required beforehand.
#
# PRIVATE repo / fork (GitHub; read-only fine-grained token, permission "Contents: read"):
#   read -rsp 'Token: ' T; echo; curl -fsSL -H "Authorization: Bearer $T" -H "Accept: application/vnd.github.raw" \
#     https://api.github.com/repos/dasehe/AIOC/contents/install.sh | GH_TOKEN=$T bash; unset T
# Public repo:
#   curl -fsSL https://raw.githubusercontent.com/dasehe/AIOC/main/install.sh | bash
#
# Variables: CB_REPO=owner/repo  CB_REF=main|tag|commit  CB_HOST=github.com  CB_URL=full URL (overrides HOST/REPO)
# Options:   --pull  (only download/update, do not launch the installer)
main() {
  set -Eeuo pipefail
  local DEST=${CB_DEST:-/opt/aioc} SRC=/etc/aioc/source.conf pull_only=0
  [[ ${1:-} == --pull ]] && pull_only=1
  [[ $EUID -eq 0 ]] || { echo "✗ Run as root" >&2; exit 1; }
  # Values saved by a previous install (environment variables take precedence)
  if [[ -f $SRC ]]; then local k v; while IFS='=' read -r k v; do [[ -n ${!k:-} ]] || export "$k=$v"; done <"$SRC"; fi
  local REPO=${CB_REPO:-dasehe/AIOC} REF=${CB_REF:-main} HOST=${CB_HOST:-github.com}
  local URL=${CB_URL:-}
  [[ -n $URL || -n $REPO ]] || { echo "✗ Missing CB_REPO=owner/repo" >&2; exit 1; }
  [[ -n $URL ]] || URL="https://$HOST/$REPO.git"

  if [[ ${CB_SKIP_APT:-0} != 1 ]]; then
    echo "▶ Installing dependencies (git, curl, whiptail)…"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq git curl ca-certificates whiptail
  fi

  ASKF=$(mktemp); trap 'rm -f "${ASKF:-}"' EXIT
  cat >"$ASKF" <<'EOS'
#!/bin/sh
case "$1" in Username*) echo x-access-token;; *) echo "$GH_TOKEN";; esac
EOS
  chmod 700 "$ASKF"

  fetch() {  # fetch [con_token]
    mkdir -p "$DEST"; cd "$DEST"
    [[ -d .git ]] || { git init -q; git remote add origin "$URL"; }
    git remote set-url origin "$URL"
    if [[ ${1:-} == auth ]]; then
      GIT_ASKPASS=$ASKF GIT_TERMINAL_PROMPT=0 git fetch -q --depth 1 origin "$REF"
    else
      GIT_TERMINAL_PROMPT=0 git fetch -q --depth 1 origin "$REF"
    fi
    git reset -q --hard FETCH_HEAD
  }
  echo "▶ Downloading $URL ($REF)…"
  if [[ -n ${GH_TOKEN:-} ]]; then export GH_TOKEN; fetch auth
  elif ! fetch 2>/dev/null; then
    [[ -r /dev/tty ]] || { echo "✗ Private repo: export GH_TOKEN" >&2; exit 1; }
    read -rsp "Read-only access token for $URL: " GH_TOKEN </dev/tty; echo
    export GH_TOKEN; fetch auth
  fi
  unset GH_TOKEN

  mkdir -p /etc/aioc
  # keep group access for pvebridge once aioc.sh created it (an update must not lock the pve-api wrapper out)
  if getent group pvebridge >/dev/null; then chgrp pvebridge /etc/aioc; chmod 750 /etc/aioc; else chmod 700 /etc/aioc; fi
  printf 'CB_REPO=%s\nCB_REF=%s\nCB_HOST=%s\nCB_URL=%s\n' "$REPO" "$REF" "$HOST" "${CB_URL:-}" >"$SRC"; chmod 600 "$SRC"
  chmod +x "$DEST"/*.sh
  ln -sf "$DEST/aioc.sh" /usr/local/sbin/aioc
  echo "✓ Code in $DEST (command: aioc)"
  (( pull_only )) && return 0
  [[ ${CB_NOLAUNCH:-0} == 1 ]] && return 0
  exec </dev/tty
  exec "$DEST/aioc.sh" install
}
main "$@"
