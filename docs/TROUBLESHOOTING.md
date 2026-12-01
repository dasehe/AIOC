# Troubleshooting


First step, always: `aioc status` and `journalctl -u aioc -n 50 --no-pager`.

| Symptom | Cause / fix |
|---|---|
| `Remote Control requires a claude.ai subscription` | You are not logged in with a claude.ai account, or `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` is set. Unset it and run `aioc relink`. |
| `requires a full-scope login token` | You used `claude setup-token`/`CLAUDE_CODE_OAUTH_TOKEN`. Use `claude auth login` (via `aioc link`). |
| `Remote Control is disabled by your organization's policy` | Team/Enterprise: an Owner must enable the Remote Control toggle (Claude Code admin settings) and your role needs the remote-control permission. |
| `Workspace not trusted` | The first run needs a terminal to accept the trust prompt: use `aioc link` (interactive), not the service. |
| Session not visible in claude.ai/code | `systemctl status aioc`; check you are signed in with the same account; Remote Control must be reachable (outbound 443). |
| Service restarts every ~15 s | Not linked yet or login expired: `aioc link` / `relink`. |
| Wizard says a terminal is needed | Run it from a real shell (`pct enter` / console). With `curl | bash` the installer reattaches to `/dev/tty`; over non-interactive SSH use `ssh -t`. |
| `Could not download the Proxmox CA` | The CT cannot reach `https://<node>:8006` — add the firewall rule (see INSTALL §6) and check the IP. |
| `pve-api` returns 401/403 | Token wrong, expired or ACL/role too small. Recreate it (`aioc pve-cmds`) and `reconfigure`. Check the ACL path matches what you query. |
| TLS error on `pve-api` | The node address must be in the Proxmox certificate (IP/hostname); re-download the CA with `reconfigure`. |
| Container has no Internet after enabling firewall | The datacenter firewall is on but rules block DNS/443. Check your CT firewall file; `OUT ACCEPT` for your DNS must come before `OUT DROP` of private ranges. |
| `apt`/installs fail in `sandbox` | Expected: no sudo for Claude. Install as root yourself, or switch to `full` via `reconfigure`. |
| `bypass on` has no effect | Only applies in Remote Control mode, and requires reconnecting after the service restarts. |
| `pve-api-real: /etc/aioc/bridge.env: Permission denied` | `/etc/aioc` lost group access (fixed in newer versions). As root: `chmod 750 /etc/aioc; chgrp pvebridge /etc/aioc`, then `aioc update`. |
| Session disappeared from claude.ai/code | `aioc start` (or `aioc restart`); if it asks to log in, `aioc link`. See `aioc logs`. |
| `update` asks for a token | The repo is private: paste a read-only token, or set `GH_TOKEN`. |
| `unattended-upgrades` surprises | Disable the "automatic security updates" checkbox in `reconfigure`. |

Still stuck? Open an issue with the output of `aioc status` (remove IPs/tokens first).
