# Commands, paths and files


## `aioc <command>` (run as root inside the container)

| Command | What it does |
|---|---|
| `install` | First-time wizard (launched by `install.sh`). |
| `reconfigure` | Change environment, Proxmox access, SSH, security options, linking mode; re-applies everything. |
| `link` | Link/start the Claude session (Remote Control login, or runner key). |
| `start` / `stop` / `restart` | Start (and enable on boot), stop (and disable) or restart the session service, e.g. if it was stopped by mistake. |
| `logs` | Last 60 lines of the service log. |
| `relink` | Log out and link again (switch Claude account). |
| `status` | Service state, Internet check, reachability test of a private address, Proxmox API check, last audited calls. |
| `lockdown` / `unlock` | Panic button: stop the service, remove the token and sudo from the CT / restore. Also cut the network and revoke the token on Proxmox. |
| `pve-revoke` | Deletes this CT's Proxmox user and token (asks for an admin login once, not stored). With a FULL AUTO `root@pam` token it deletes only the token, never the `root@pam` user. |
| `pve-cmds` | Prints the `pveum` commands to create the user, role, token and ACL on the Proxmox host. |
| `memory` | Edit your instructions file for Claude. |
| `backup [file]` / `restore <file>` | Save/restore the persistent memory and workspace (no token, no login) to rebuild a container without losing context. Run `restore` on the fresh container after `install`. |
| `bypass on [min]` / `off` / `status` | Temporarily allow bypass-permissions mode (1–1440 min, default 60). Remote Control mode only. |
| `update` | Pull the latest version of the repo and re-apply the configuration (keeps your settings and memory). |
| `refresh` | Re-apply scripts/config from the current files, no download. |
| `ssh-add NEWUSER@HOST [--admin USER] [--no-sudo] --password-stdin` | Add an SSH target without the wizard (run as root, e.g. `printf '%s' "$PW" \| sudo aioc ssh-add claude@10.0.0.5 --admin root --password-stdin`). Logs in once as the admin account to create the user, install this CT's key (and passwordless sudo unless `--no-sudo`), then saves the target. The password is read from stdin, used once and never stored. On a Proxmox host in FULL AUTO it creates a `root@pam` API token. |
| `vault [status\|url\|restart\|logs\|init\|auto on\|off\|remove]` | Credential vault: state and web address, create it, turn *unlock after reboot* on/off, remove. See [VAULT.md](VAULT.md). |
| `uninstall` | Remove service, users, Claude Code, configuration **and memory** (asks separately about the vault data). |

Environment variables for `install.sh`: `CB_REPO` (owner/repo), `CB_REF` (branch/tag/commit), `CB_HOST`, `CB_URL`, `GH_TOKEN` (private repos).

## Paths inside the container

| Path | Purpose |
|---|---|
| `/opt/aioc/` | The repo (updated by `aioc update`). |
| `/etc/aioc/ct.conf` | Your choices (root only). |
| `/etc/aioc/bridge.env` | Runtime config + Proxmox token (readable only by `pvebridge`). |
| `/etc/aioc/pve-ca.pem` | Pinned Proxmox CA. |
| `/etc/claude-code/managed-settings.json` | Managed Claude Code permissions (generated). |
| `/etc/claude-code/CLAUDE.md` | Managed instructions: environment rules + import of your instructions (generated). |
| `/home/claude/memory/INSTRUCTIONS.md` | **Your** rules for Claude (edit freely). |
| `/home/claude/memory/MEMORY.md` | Notes Claude keeps between sessions. |
| `/home/claude/work/` | Claude's working directory (included in `backup`). |
| `/opt/vault/`, `/etc/vault/`, `/var/lib/vault/` | Credential vault: program, config + certificate, encrypted data and audit log ([VAULT.md](VAULT.md)). |
| `/var/log/aioc/audit.log` | Every `pve-api` call (time, node, method, path, parameter names). |
| `aioc.service` | systemd unit that keeps the Remote Control server running. |

## `local-ai` (local model, if configured)

```bash
local-ai info | models | test
local-ai ask "summarize" -f /home/claude/work/app.log [-m model] [--max 4096]
cat data.csv | local-ai ask "classify each row" -f -
local-ai agent "write tests for ~/work/tool.py and run them"
```

Config: `/home/claude/.config/aioc/local.env` (0600). Log: `/home/claude/.local/state/aioc/local-ai.log` (metadata only).

## `vault` (secrets for the agent and services)

```
vault status | search <words> | list | show <name>
vault exec -e VAR=name#field -- command        # inject a secret, never print it
vault render template /run/svc/conf            # fill {{vault:name#field}}
vault set <name> [--purpose ..] [--rules ..] [--access ..] --secret-stdin --user-confirmed "owner's words"
vault delete <name> --user-confirmed "..."     # (writes need the owner's confirmation)
vault unlock-agent | audit | init | agent enable|disable   # init/agent: root only
```

MCP server for any agent: `/usr/local/bin/vault-mcp`. Full guide: [VAULT.md](VAULT.md).

## `pve-api` (what Claude uses for Proxmox)

```
pve-api GET /nodes
pve-api GET /nodes/pve1/qemu
pve-api POST /nodes/pve1/qemu/100/status/start
pve-api GET /version @192.168.1.11      # pick a node from your configured list
```

Allowed methods depend on your level; paths are validated; sensitive endpoints (`/access`, consoles, `execute`, start/stop-all) are blocked for non-GET.
