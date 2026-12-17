# Security model


aioc gives an AI agent a place to run commands and, optionally, access to your Proxmox and network. Treat it like any automation account: grant the minimum, isolate it, and keep a way to cut it off.

## Layers (strongest to weakest)

| Layer | Enforced by | Strength |
|---|---|---|
| **Network firewall** of the container | Proxmox firewall (`/etc/pve/firewall/<CTID>.fw`) | **Hard boundary.** Nothing in the container can change it. |
| **Token role / ACL** | Proxmox (`pveum`) | **Hard boundary** for what the API allows, whatever the model tries. |
| **`pve-api` wrapper** | Separate Linux user inside the CT | Strong in `sandbox` (the model cannot read the token). Defence in depth: method/path allow-list, audit log. **Not a boundary in `full`** (sudo can read it). |
| **Claude Code permissions** | Managed settings (`/etc/claude-code/managed-settings.json`) | Guard rails and confirmations. Useful, but not a security boundary on their own. |
| **Credential vault** | Separate `vault` user, encrypted at rest, per-user policy | Strong in `sandbox` (the agent user cannot read the data). In `full`/`fullauto` the agent is root in the CT, so treat the policy as a guard rail. See [VAULT.md](VAULT.md). |
| **Instructions / memory** | `CLAUDE.md` + your files | Guidance only. |

**Protect what must not be touched.** With `admin` level on `/`, Claude could delete any VM/CT, including its own container. Scope the ACL to a pool, and enable *Options → Protection* on the AIOC container and on critical VMs (it blocks removal and disk destruction in Proxmox).

Rule of thumb: **rely on the firewall and the token role, not on the model's good behaviour.**

## Environments

- **sandbox** (default): no sudo, no `ssh`/`scp`, confirmations on, `pve-api` limited by your level. The token is unreadable by the `claude` user.
- **full**: passwordless sudo and broad permissions. Claude is effectively root inside the CT and can read any secret stored there, including the Proxmox token. Use it for disposable labs, keep the firewall tight, and prefer Proxmox access `none` or `readonly`.
- **fullauto**: no restrictions and no confirmations. Same as `full`, plus bypass-permissions mode, no managed rules, no blocked `pve-api` paths (consoles, `/access`, `execute`), a `root@pam` API token (privilege separation off; Proxmox still refuses a few root-only operations to tokens, such as LXC feature flags and `execute`) and optional root SSH on the Proxmox host. Only the CT firewall, your snapshots and backups stand between a mistake and its consequences. The audit log stays on.

## Proxmox access levels

| Level | Role | Notes |
|---|---|---|
| none | — | No token is created. |
| readonly | `PVEAuditor` | Read-only. |
| operator | `ClaudeOperator` | Audit + power management, snapshots, backups. No create/delete, no rollback. |
| admin | `ClaudeAdmin` | Create/modify/delete VMs and CTs. Always scope the ACL to a pool or VM list. Never `Administrator`; no `Sys.Modify`, `User.Modify`, `Permissions.Modify`. |

If you choose *existing user + password* instead, the password is kept in `/etc/aioc/bridge.env` (mode 600, owner `pvebridge`) and the user keeps whatever permissions you gave it: prefer a token, which can be revoked on its own.

The token uses *privilege separation*: its ACL is independent of the user's. Revoke it any time with `aioc pve-revoke` (or `pveum user delete claude-<hostname>@pve`).

## Secrets

Keep secrets in the credential vault ([VAULT.md](VAULT.md)), not in chats, memory or files: the agent injects them into commands without printing them, and your rules (purpose, allowed actions, forbidden commands, global rules) travel with each credential. The master passphrase is never stored; with *unlock after reboot* a key stays in the CT, so a copy of the disk or a snapshot can open the vault: turn that off (or use the Proxmox-host key mode) if that matters more than unattended restarts.

## Known risks

- **Prompt injection**: any text Claude reads (web pages, logs, files, repos) may try to steer it. Confirmations and a tight firewall limit the damage; do not run `full` with broad network access on untrusted inputs.
- **Bypass mode** removes confirmations. It is forbidden by default; `aioc bypass on 30` enables it temporarily (auto-revert). While active, your firewall is the only control. In `full`, Claude has sudo and could re-enable it itself.
- **FULL AUTO** by design has no guard rails: a wrong instruction or prompt injection can delete VMs and storage or change users and permissions in Proxmox. Use it only in a CT with a restrictive firewall, take snapshots/backups first, and revoke the token (`aioc pve-revoke`) when you stop using it. Passwords given to `aioc ssh-add` pass through the chat, so use accounts you can rotate.
- **SSH keys**: if you enable them, the key lives in the CT and grants real access to the targets. Restrict it per target (`from=`, `command=`, `no-port-forwarding`).
- **Transcripts**: with Remote Control, session transcripts are stored on Anthropic's servers under your account's data policy. Don't paste secrets into a session.
- **Supply chain**: `install.sh` runs as root. Review it, pin a tag (`CB_REF=v0.1.0`), and enable 2FA on any account that can push to the repo you install from.
- **Self-hosted runner mode** executes model-directed code with the runner's environment secret on the same host; read Anthropic's hardening guidance before using it beyond a lab.

## Recommended hardening

1. Dedicated VLAN + Proxmox firewall with `policy_out: DROP` and explicit allows.
2. Snapshot before granting more access or running `bypass`.
3. Token scoped to a pool, with the lowest role that works.
4. Keep `confirm before acting`, `forbid bypass` and `managed rules only` ticked.
5. Review `/var/log/aioc/audit.log` periodically.
6. Know your panic button: `aioc lockdown`, plus revoking the token on Proxmox and cutting the CT's network.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) in the repository root.
