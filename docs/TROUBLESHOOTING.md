# Troubleshooting


First step, always: `aioc status` and `journalctl -u aioc -n 50 --no-pager`.

| Symptom | Cause / fix |
|---|---|
| `Remote Control requires a claude.ai subscription` | You are not logged in with a claude.ai account, or `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` is set. Unset it and run `aioc relink`. |
| `requires a full-scope login token` | You used `claude setup-token`/`CLAUDE_CODE_OAUTH_TOKEN`. Use `claude auth login` (via `aioc link`). |
| `Remote Control is disabled by your organization's policy` | Team/Enterprise: an Owner must enable the Remote Control toggle (Claude Code admin settings) and your role needs the remote-control permission. |
| `Workspace not trusted` | The first run needs a terminal to accept the trust prompt: use `aioc link` (interactive), not the service. |
| Conversation shows "Remote Control disconnected" while the service is running | The service accepts a limited number of simultaneous conversations (`--capacity`, default 2) and idle conversations that are still attached count. The log (`aioc logs`) shows `Capacity: 2/2`. Raise `AGENT_CAPACITY` in `/etc/aioc/ct.conf` (e.g. 4), run `aioc refresh`, and give the CT about 400 MB RAM per conversation (a conversation uses ~200 MB, the service ~120 MB). |
| Session not visible in claude.ai/code | `systemctl status aioc`; check you are signed in with the same account; Remote Control must be reachable (outbound 443). |
| Service restarts every ~15 s | Not linked yet or login expired: `aioc link` / `relink`. |
| Wizard says a terminal is needed | Run it from a real shell (`pct enter` / console). With `curl | bash` the installer reattaches to `/dev/tty`; over non-interactive SSH use `ssh -t`. |
| `Could not download the Proxmox CA` | Either the CT cannot reach `https://<node>:8006` (add the firewall rule, see INSTALL §6, and check the IP) or your Proxmox no longer serves `/pve-root-ca.pem` over HTTP (recent versions answer `500 no such file`). Choose *file* in the menu and copy `/etc/pve/pve-root-ca.pem` to the CT, or use FULL AUTO, which reads it over SSH as root. |
| `pve-api` returns 401/403 | Token wrong, expired or ACL/role too small. Recreate it (`aioc pve-cmds`) and `reconfigure`. Check the ACL path matches what you query. |
| TLS error on `pve-api` / `does not verify for <ip>` | The node address must be in the Proxmox certificate (IP/hostname). If the node's IP changed, the certificate still lists the old one: on the Proxmox host run `pvecm updatecerts --force`, then reinstall the CA (`/etc/pve/pve-root-ca.pem` -> `/etc/aioc/pve-ca.pem`, readable by group `pvebridge`) and set `PVE_INSECURE=0`. Skipping verification (`PVE_INSECURE=1`) works but is less secure. |
| `Permission check failed (user != root@pam)` from `pve-api` | Proxmox reserves a few operations (LXC feature flags such as `keyctl`, the batch `execute` endpoint) to the real `root@pam` login and refuses them to API tokens, even a `root@pam` token. Do them over SSH on the host (`pct`, `qm`, `pvesh`) if FULL AUTO installed the root key. |
| `aioc ssh-add`: `Permission denied` / `could not create the user` | The admin password (or user) for that host is wrong, or password logins are disabled for it. Nothing is changed on failure. Check with `ssh <admin>@<host>` and retry; the password is read from stdin and never stored. |
| Container has no Internet after enabling firewall | The datacenter firewall is on but rules block DNS/443. Check your CT firewall file; `OUT ACCEPT` for your DNS must come before `OUT DROP` of private ranges. |
| `apt`/installs fail in `sandbox` | Expected: no sudo for Claude. Install as root yourself, or switch to `full` via `reconfigure`. |
| `bypass on` has no effect | Only applies in Remote Control mode, and requires reconnecting after the service restarts. |
| `pve-api-real: /etc/aioc/bridge.env: Permission denied` | `/etc/aioc` lost group access (fixed in newer versions). As root: `chmod 750 /etc/aioc; chgrp pvebridge /etc/aioc`, then `aioc update`. |
| Session disappeared from claude.ai/code | `aioc start` (or `aioc restart`); if it asks to log in, `aioc link`. See `aioc logs`. |
| `update` asks for a token | The repo is private: paste a read-only token, or set `GH_TOKEN`. |
| `unattended-upgrades` surprises | Disable the "automatic security updates" checkbox in `reconfigure`. |

Still stuck? Open an issue with the output of `aioc status` (remove IPs/tokens first).

## Credential vault
- **Browser warns about the certificate:** the vault uses a self-signed certificate. Compare the SHA-256 fingerprint shown by `aioc vault url` once, then accept it.
- **The agent says the vault is locked:** after a reboot the vault stays locked unless *unlock after reboot* is on. Open `aioc vault url` and enter the passphrase, or run `aioc vault auto on`. The agent itself reconnects regardless.
- **Cannot reach the web UI from another network:** only the container's own subnets are allowed. Add yours (e.g. a VPN) to `allow` in `/etc/vault/config.json` and run `aioc vault restart`. Never publish the port to the internet.
- **Forgot the passphrase:** it cannot be recovered. Restore an older backup of `vault.enc` that you still can open, or create a new vault (`aioc vault remove`, then `aioc vault init`).
