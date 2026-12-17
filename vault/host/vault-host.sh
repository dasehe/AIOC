#!/usr/bin/env bash
# vault-host.sh — run AS ROOT ON THE PROXMOX HOST (not inside the container).
# Keeps the key of the vault's "host-held agent unlock" on the host and delivers it to the
# container at every start (hookscript), so container backups/snapshots never contain it.
#   vault-host.sh status  <CTID>
#   vault-host.sh install <CTID> [--storage NAME] [--enable-snippets]
#   vault-host.sh remove  <CTID>
set -Eeuo pipefail
KEYDIR=${VAULT_KEYDIR:-/root/.vault-keys}
PVECFG=${PVE_CFG:-/etc/pve}
HOOK_NAME=vault-key-hook.sh
die() { echo "✗ $*" >&2; exit 1; }
log() { echo "▶ $*"; }
cmd=${1:-}; CT=${2:-}; shift 2 || true
[[ $cmd =~ ^(status|install|remove)$ && $CT =~ ^[0-9]+$ ]] || die "usage: $0 {status|install|remove} <CTID> [--storage NAME] [--enable-snippets]"
STORAGE=""; ENABLE=0
while (($#)); do case $1 in --storage) STORAGE=${2:?}; shift 2;; --enable-snippets) ENABLE=1; shift;; *) die "unknown option: $1";; esac; done
pct config "$CT" >/dev/null 2>&1 || die "CT $CT does not exist on this host"

find_storage() {  # first active storage that accepts «snippets» content
  pvesm status --content snippets 2>/dev/null | awk 'NR>1 && $3=="active"{print $1; exit}'
}
hook_ref() { pct config "$CT" | awk -F': ' '$1=="hookscript"{print $2}'; }

case $cmd in
status)
  echo "CT $CT · hookscript: $(hook_ref || true)"
  [[ -f $KEYDIR/$CT.key ]] && echo "key on the host: yes ($(stat -c %s "$KEYDIR/$CT.key") bytes, mode $(stat -c %a "$KEYDIR/$CT.key"))" || echo "key on the host: no"
  echo "snippets storage: $(find_storage || true)"
  pct status "$CT"
  ;;
install)
  [[ $(pct status "$CT") == *running* ]] || die "CT $CT must be running so the key can be collected"
  pct exec "$CT" -- test -s /run/vault-key/agent.key || die "no key at /run/vault-key/agent.key inside the CT: enable host mode in the vault web UI first"
  cur=$(hook_ref || true)
  [[ -z $cur || $cur == *"$HOOK_NAME" ]] || die "the CT already has another hookscript ($cur); not overwriting it"
  [[ -n $STORAGE ]] || STORAGE=$(find_storage || true)
  if [[ -z $STORAGE ]]; then
    die "no storage accepts «snippets»; pick one with --storage NAME --enable-snippets (this changes its content setting)"
  fi
  if ! pvesm status --content snippets 2>/dev/null | awk -v s="$STORAGE" 'NR>1 && $1==s{f=1} END{exit !f}'; then
    ((ENABLE)) || die "storage $STORAGE does not accept snippets; repeat with --enable-snippets if you authorise it"
    content=$(awk -v s="$STORAGE" '/^[a-z]+: /{f=($2==s)} f&&$1=="content"{print $2}' "$PVECFG/storage.cfg")
    [[ -n $content ]] || die "could not read the content setting of $STORAGE"
    log "enabling snippets on $STORAGE (current content: $content)"
    pvesm set "$STORAGE" --content "$content,snippets"
  fi
  install -d -m 700 "$KEYDIR"
  tmp=$(mktemp "$KEYDIR/.k.XXXXXX"); trap 'rm -f "$tmp"' EXIT
  pct exec "$CT" -- cat /run/vault-key/agent.key > "$tmp"
  [[ $(stat -c %s "$tmp") -eq 32 ]] || die "the collected key is not 32 bytes"
  chmod 400 "$tmp"; mv -f "$tmp" "$KEYDIR/$CT.key"; trap - EXIT
  hook=$(pvesm path "$STORAGE:snippets/$HOOK_NAME")
  install -d -m 755 "$(dirname "$hook")"
  cat > "$hook" <<'HOOK'
#!/bin/bash
# Delivers the vault's agent-unlock key to the CT after every start.
vmid="$1"; phase="$2"
[ "$phase" = "post-start" ] || exit 0
key="${VAULT_KEYDIR:-/root/.vault-keys}/$vmid.key"
[ -s "$key" ] || exit 0
(
  for i in $(seq 1 150); do
    if pct exec "$vmid" -- test -d /run/systemd/system >/dev/null 2>&1; then
      if pct exec "$vmid" -- install -d -m 0750 -o vault -g vault /run/vault-key >/dev/null 2>&1 \
         && pct push "$vmid" "$key" /run/vault-key/agent.key --perms 0400 >/dev/null 2>&1 \
         && pct exec "$vmid" -- chown vault:vault /run/vault-key/agent.key >/dev/null 2>&1; then
        logger -t vault-key "key delivered to CT $vmid"; exit 0
      fi
    fi
    sleep 2
  done
  logger -t vault-key "could not deliver the key to CT $vmid"
) >/dev/null 2>&1 &
exit 0
HOOK
  chmod 755 "$hook"
  pct set "$CT" --hookscript "$STORAGE:snippets/$HOOK_NAME" >/dev/null
  log "done: key at $KEYDIR/$CT.key and hookscript $STORAGE:snippets/$HOOK_NAME assigned to CT $CT"
  echo "It takes effect at the next CT start. To test without rebooting run the hook by hand: «$hook $CT post-start»."
  ;;
remove)
  cur=$(hook_ref || true)
  if [[ $cur == *"$HOOK_NAME" ]]; then pct set "$CT" --delete hookscript >/dev/null; log "hookscript removed from CT $CT"; fi
  if [[ -f $KEYDIR/$CT.key ]]; then shred -u "$KEYDIR/$CT.key" 2>/dev/null || rm -f "$KEYDIR/$CT.key"; log "host key destroyed"; fi
  if [[ $cur == *"$HOOK_NAME" ]]; then
    still=0; for c in "$PVECFG"/lxc/*.conf "$PVECFG"/qemu-server/*.conf; do [[ -f $c ]] && grep -q "hookscript:.*$HOOK_NAME" "$c" && still=1; done
    if ((still == 0)); then
      f=$(pvesm path "$cur" 2>/dev/null || true)
      if [[ -n $f && -f $f ]]; then rm -f "$f"; log "hook script deleted (no other guest uses it)"; fi
    fi
  fi
  ;;
esac
