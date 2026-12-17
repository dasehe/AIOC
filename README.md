# AIOC · AI Operations Center

**Give your AI a home lab. Cloud brain, local hands.**

Cloud AI agents are powerful, but they can't see your network and their sandbox limits what they can download, install or run. **AIOC** puts a Linux container in your own Proxmox where an AI agent works under *your* rules: a **sandbox** to experiment freely, and a **full** environment for real work on your local network — driven from your phone or browser, with the power of the online model (plus your own local model as a helper).

You decide what each container can reach. When something goes wrong you roll it back, destroy it and recreate it in minutes.

## AI providers

| Provider | Agent | Status |
|---|---|---|
| **Anthropic Claude** | [Claude Code](https://code.claude.com) + Remote Control, driven from [claude.ai/code](https://claude.ai/code) | ✅ Available |
| **Google Antigravity** | [Antigravity CLI](https://antigravity.google) (`agy`) + Remote Control, driven from antigravity.google.com | ✅ Available (new, see note) |
| Google Gemini | Gemini CLI | 🔜 Coming soon |
| OpenAI | Codex CLI | 🔜 Coming soon |
| Local (Ollama / LM Studio) | Helper for Claude: `local-ai` hands tasks to a model on your own hardware, which can also work in the CT workspace | ✅ Available (as helper) · standalone 🔜 |

The wizard asks which provider to use. The process is the same for both Claude and Antigravity, and **only one of them can be active at a time**: the chosen one is installed and started. Switching later with `aioc reconfigure` stops the other one (its files and login are kept, nothing is deleted).

Antigravity notes: it only has *allow* rules (no deny/ask lists and no locked system policy), so the Proxmox firewall is the real wall; linking is Remote Control or manual (no self-hosted runner); `local-ai agent` and `aioc bypass` are Claude-only; login is a Google account (open the link on any device, paste the code). The rest of this documentation describes the Claude flow.

**Vault use by the AI.** During install you are asked whether the AI may use the vault on its own (default yes, recommended): it searches the vault before asking you for any secret, **saves anything secret you tell it in the chat** into the vault right away (and tells you), and uses stored secrets without asking each time. Deleting entries still needs your confirmation. Change it any time in `aioc reconfigure` > Security.

---

## Why an Ops Center?

| | Cloud sandbox | AI Operations Center |
|---|---|---|
| Reaches your LAN / Proxmox | No | **Yes, only what you allow** |
| Download, install, compile, run services | Restricted | **Free in `full`** |
| Persistent workspace and memory | Per session | **Yes** (survives restarts and rebuilds via backup) |
| Blast radius | n/a | **One container + firewall + token role** |
| Reset | n/a | **Snapshot rollback or destroy & recreate** |
| Where the model runs | Cloud | **Cloud (full power) — the commands run locally** |

Typical uses: test scripts and tools in a throwaway lab, audit your Proxmox with a read-only token, scan and document your network, run maintenance with confirmations, let Claude build and trial things you would never run on a production host.

## Credential vault (secure by default)

Passwords, tokens and keys never go into chats, memory or plain files. AIOC installs an **encrypted vault**: you set one master passphrase in the wizard and manage entries from a web page or just by talking to the agent. The agent finds the right credential by meaning ("help me open a port on my router"), reads what it is for and your rules for it, uses it **without seeing it**, and asks you before it saves or deletes anything. It survives reboots (the agent reconnects by itself; the vault can unlock itself or wait for you). Works with any agent that can run a shell command or speak MCP. See **[docs/VAULT.md](docs/VAULT.md)**.

## The idea: one container per trust zone

Containers are cheap. Instead of one powerful box, run several small ones, each with its own firewall rules and token:

```
                  claude.ai/code  (phone · browser · app)
                           ▲  outbound HTTPS only
 ┌─ Proxmox ───────────────┼───────────────────────────────────┐
 │  cb-sandbox      cb-lab           cb-recon        cb-ops     │
 │  isolated        full, internet   read-only LAN   scoped     │
 │  disposable      only, rollback   + API readonly  operator   │
 │ ──────────── Proxmox firewall · default deny ───────────────│
 └───────────────────────────────────────────────────────────────┘
```

Each shows up as its own session in claude.ai/code. Layouts, templates, rebuild workflow and the "Claude creates its own disposable CTs" pattern: **[docs/ENVIRONMENTS.md](docs/ENVIRONMENTS.md)**.

## Quick install

**Requirements**: Proxmox VE with a Debian 12/13 (or Ubuntu) container, a Claude **Pro, Max, Team or Enterprise** plan (Remote Control does not work with API keys), and outbound Internet from the container.

1. **Create the container** (Debian, *unprivileged*, 1 vCPU, 768 MB RAM, 6–8 GB disk) and take an empty snapshot.
2. **Inside the container, as root**, run:

   ```bash
   apt-get update && apt-get install -y curl
   curl -fsSL https://raw.githubusercontent.com/dasehe/AIOC/main/install.sh | bash
   ```

   Prefer to read it first? Download it and review it:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/dasehe/AIOC/main/install.sh -o install.sh
   less install.sh && bash install.sh
   ```

3. **Pick a mode**: **SANDBOX** (Claude stays inside the CT; downloads only with your approval), **FULL** (everything allowed; the wizard creates a restricted user, the `AI-Administrators` group and a token on your Proxmox, and can set up other machines over SSH, using admin logins you type once) or **FULL AUTO** (no restrictions and no confirmations: root in the CT, a `root@pam` token on Proxmox, autonomous; **high risk**, the wizard warns you first).
4. **Link your account**: open the login URL, paste the code and accept the prompts. Your container now appears as a session in claude.ai/code.

Full guide, including firewall and Proxmox token: [docs/INSTALL.md](docs/INSTALL.md).

## Environments and access levels

Two independent choices per container:

| Environment | Meaning |
|---|---|
| **sandbox** *(default)* | Isolated: no sudo, no `ssh`, Claude asks before acting. Only reaches what you grant. |
| **full** | Free inside the container: sudo, install, download and connect without prompts. The CT is disposable; your firewall is the limit. |
| **fullauto** | **No restrictions, no confirmations.** Everything in `full`, plus bypass-permissions mode, a `root@pam` API token (and optional root SSH on the Proxmox host) and no blocked API paths. For people who accept the risk of full autonomy: use snapshots and a tight firewall. |

| Proxmox access | What Claude can do with the API |
|---|---|
| **none** *(default)* | Nothing: `pve-api` is disabled. |
| **readonly** | Read only (`GET`, role `PVEAuditor`). |
| **operator** | Read + power on/off, snapshots, backups (with confirmation; no delete). |
| **admin** | Create, modify and delete VMs/CTs (with confirmation; high risk — scope it to a pool). |

## Disposable by design

```bash
aioc backup /root/cb.tgz      # memory + workspace (no credentials)
# ...destroy the CT in Proxmox, create a fresh one (or clone your template)...
aioc restore /root/cb.tgz     # after install: memory and workspace are back
```

Snapshot before risky tasks (`pct snapshot`), roll back with `pct rollback`, build a golden **template** before linking an account, and clone it for every new lab. See [docs/ENVIRONMENTS.md](docs/ENVIRONMENTS.md).

## Security in 30 seconds

- No sshd and no inbound ports: the container only makes outbound connections.
- The Proxmox token belongs to a separate user: in `sandbox` Claude **cannot read it**, only call `pve-api`, which validates method and path and logs every call to `audit.log`.
- Managed Claude Code permissions (not editable from the session); bypass-permissions mode disabled by default, available temporarily with `aioc bypass on 30`.
- `aioc lockdown` stops the service and removes the token and sudo from the CT instantly.
- **FULL AUTO** removes every guard rail by design: a wrong instruction can destroy VMs, data or your network. Add machines later with `aioc ssh-add`; admin passwords are used once and never stored.
- **Important**: in `full`, Claude is root inside the container. The real limits are the Proxmox firewall and the token role, not Claude's own rules. Read [docs/SECURITY.md](docs/SECURITY.md) before opening it to your network.

## Persistent instructions and memory

The installer creates `/home/claude/memory/INSTRUCTIONS.md` (your rules; edit them with `aioc memory`) and `MEMORY.md` (notes Claude keeps between sessions). It never stores passwords or tokens there.

## Commands

`aioc <command>`: `install · vault · reconfigure · link · relink · start · stop · restart · logs · status · lockdown · unlock · pve-cmds · pve-revoke · memory · backup · restore · refresh · ssh-add · bypass on|off · update · uninstall`. Details in [docs/COMMANDS.md](docs/COMMANDS.md).

## Project status

**Beta.** The installer is syntax-checked and only partially tested; review the code before using it in production and start with `sandbox` in a snapshotted container. Claude Code evolves quickly: if a flag or setting changes, please open an issue. Community project, **not affiliated with Anthropic, Google, OpenAI or any AI vendor**, provided without warranty (see [LICENSE](LICENSE)).

## Documentation

- [docs/ENVIRONMENTS.md](docs/ENVIRONMENTS.md): designing your ops center — container layouts, templates, rebuilds
- [docs/INSTALL.md](docs/INSTALL.md): step-by-step install, firewall and Proxmox token
- [docs/VAULT.md](docs/VAULT.md): credential vault — encrypted secrets for the agent and your services, managed from the web or in plain language
- [docs/SECURITY.md](docs/SECURITY.md): security model and best practices
- [docs/COMMANDS.md](docs/COMMANDS.md): commands, paths and files
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md): common problems
- [docs/DIAGNOSTIC.md](docs/DIAGNOSTIC.md): checklist to verify the installation (run it from the container session)

## License

Free to use, personally or in a company, and free to modify or fork. **It may not be sold** and every copy or fork must keep credit to the original author and idea (David Serrano Hernando). Licensed under Apache-2.0 with the Commons Clause (source-available, not OSI open source). See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CONTRIBUTING.md](CONTRIBUTING.md).
