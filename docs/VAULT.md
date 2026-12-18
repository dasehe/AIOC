# Credential vault

Your agent needs passwords, tokens and keys: for the router, the Proxmox hosts, the VMs, your services. They should not live in a chat, in the agent's memory or in a plain-text file. AIOC ships an **encrypted vault** that the agent and your services use, and that **you** manage from a web page or by talking to the agent.

- **You** keep the master passphrase. It is typed once, never stored, and it is the only thing that opens the vault.
- **The agent** looks things up by meaning ("the router"), reads what each credential is for and what it may or may not do with it, and uses the secret **without ever seeing it**.
- **Services** in the container use the same vault through a CLI, a small Python module or MCP tools.

It is installed by default (Security step of the wizard). Untick *Credential vault* to skip it.

## Quick start

1. During `aioc install` the wizard asks for the **master passphrase** (12+ characters; leave it empty to create it later in the web UI). It also offers **Vault unlocks itself after a reboot** (on by default, see [Reboots](#reboots-and-unattended-use)).
2. Open the web UI: `aioc vault url` prints the address (`https://<ct-ip>:8443`) and the certificate fingerprint. Your browser warns about the self-signed certificate: check the fingerprint once and accept.
3. Add what the agent will need, or just tell it in plain language: *"save the admin login of my router, purpose: manage the home network"*. The agent asks you to confirm before it writes.

## What you can say to the agent

| You say | What happens |
|---|---|
| "Help me open a port on my router" | The agent searches the vault ("router"), reads the entry's **purpose / rules / access**, checks your **global rules**, tells you what it will change if the rules ask for it, does it with the credential injected, and reports. |
| "Save the Proxmox root login, it is only for backups" | It creates an entry (you confirm), with the purpose and a rule. |
| "Never reboot anything on node 2" | You put it in the entry's *rules* (or the global rules); the agent obeys it and refuses requests that break it. |
| "Delete the old NAS entry" | It deletes it after your confirmation. |
| "Change the router password to a random one" | It uses *generate_secret*: the new password is created inside the vault and never shown in the chat. |

Passwords you type in the chat stay in the chat history. Prefer the web UI for secrets you already have, and `generate_secret` for new ones.

## Entries

Each entry has a name (`router/admin`), a group, a type, user, host/URL and a secret, plus fields written for the agent:

| Field | Meaning |
|---|---|
| **purpose** | What this credential is for, in one line. Used by search. |
| **rules** | What the agent may and must never do with it (plain language). |
| **access** | How to reach/operate the device: endpoints, login method. No secrets. The agent can record what it learns here. |
| **related** | Other entries it goes with (e.g. the router and its switch). |
| **allow_cmds / deny_cmds** | Command names the secret may (or may not) be injected into. Enforced by the vault: a guard rail against mistakes. |
| **tags / notes** | Free text. |

**Global rules** (web UI → Settings) apply to everything and are shown to the agent at the start of every task, for example: *"Never open ports to the internet without asking me. Never reboot servers. Ask before deleting anything."*

History: the last 10 versions of every entry are kept and can be restored from the web UI.

## Who can use the vault (policy)

Every system user of the container is a **principal** with a policy, edited in the web UI (Settings → Services with access):

```json
{"principals": {"claude": {"uids": [1000], "read": ["*"], "write": "confirm"},
                "backup":  {"uids": [998],  "read": ["pve/backup*"], "write": false}}}
```

- `read`: name patterns the user may read. `write`: `false`, `true` or `"confirm"` (only with the owner's confirmation, quoted in `--user-confirmed`).
- A uid that is not listed cannot use the vault at all. Policy, export, restore and passphrase changes are **web only**: the agent cannot change them.

## Using secrets

```bash
vault status                                        # state, your access, the owner's global rules
vault search router                                 # find by meaning (never shows secrets)
vault show router/admin                             # purpose, rules, access, metadata
vault exec -e PW=router/admin -- sshpass -e ssh admin@192.168.1.1     # inject as environment variable
vault render service.tpl /run/service/conf          # fills {{vault:name#field}}, mode 600
vault set name --purpose "..." --rules "..." --secret-stdin --user-confirmed "yes, save it"
```

- **MCP tools** (`vault-mcp`): `vault_status, vault_search, vault_list, vault_describe, vault_run, vault_render, vault_set, vault_delete, vault_unlock_agent, vault_audit`. There is **no tool that returns a secret**; `vault_run` redacts injected values from the output. AIOC registers the server with Claude Code automatically.
- **Python** (stdlib only): `import vaultclient; vaultclient.get("router/admin")`, `vaultclient.resolve("vault://router/admin#host")`.
- **Config files** hold the reference (`vault://name#field` or `{{vault:name#field}}`), never the value.
- Fields usable with `#`: `secret` (default), `username`, `host`, `url`, `notes`, `purpose`, `access`.
- Command guards (`allow_cmds` / `deny_cmds`) match the command name given to `vault exec` (e.g. `curl`), `render` for `vault render` and `mcp-render` for the MCP render tool: add them to `allow_cmds` if you set an allow list and want those used.

## Reboots and unattended use

The agent's own service (`aioc.service`) starts at boot and restarts on failure **whatever the vault state is**: a locked or failed vault never stops the agent from reconnecting. The vault itself starts at boot too, but it comes up **locked** unless agent unlock is on.

| Mode | After a reboot | Trade-off |
|---|---|---|
| **Ask me** (agent unlock off) | Locked until you type the passphrase in the web UI. The agent keeps working on anything that needs no secret. | Strongest: nothing on disk can open the vault. |
| **Unlocks itself** (default) | Unlocks by itself within seconds. | A key for the vault service is kept in the CT (readable only by the vault user). A copy of the disk, a snapshot or a CT backup then contains the data **and** the key. |
| **Key on the Proxmox host** | Unlocks by itself; a hook on the host hands the key to the CT at every start. | CT copies never contain the key; whoever is root on the host can read it. Needs a one-off setup on the host (`/opt/vault/host/vault-host.sh`, see below). |

Switch any time: `aioc vault auto on|off` (asks for the passphrase) or the web UI. If the vault is locked and agent unlock is on, the agent runs `vault unlock-agent` itself.

**Host key mode.** In the web UI choose *On the Proxmox host*, then run on the Proxmox host as root: `vault-host.sh install <CTID> [--storage local --enable-snippets]`. It pulls the key from the CT's memory into `/root/.vault-keys/<CTID>.key` (0400), and installs a hookscript that pushes it back into `/run/vault-key/` (tmpfs) after every CT start. The vault polls for it for 10 minutes after starting. Undo: `vault-host.sh remove <CTID>` and disable the mode in the web UI. It may change one storage's `content` list (to allow `snippets`) and the `hookscript:` line of the CT, so run it only with the owner's approval.

## Other agents (providers)

The vault does not depend on Claude. Anything that can run a shell command or speak MCP can use it:

- **Identity:** the agent's Linux user is a principal (`agent_user` in `/etc/vault/config.json`, default `claude`). One principal per agent lets each one see different entries; the installer creates the default one.
- **Tools:** register `/usr/local/bin/vault-mcp` as an MCP stdio server in the agent. Claude Code: `claude mcp add --scope user vault -- /usr/local/bin/vault-mcp` (done by AIOC). AIOC registers it for Antigravity too (`agy mcp add vault /usr/local/bin/vault-mcp`). Google's Antigravity CLI documents MCP servers in `~/.gemini/config/mcp_config.json` (and `<workspace>/.agents/mcp_config.json`), managed with `agy mcp`; Gemini CLI and Codex have their own MCP settings. Check each tool's current documentation when adding its provider.
- **Instructions:** each provider reads its own instructions file (Claude: `/etc/claude-code/CLAUDE.md`; Antigravity: `~/.gemini/GEMINI.md`, both written by AIOC). The text AIOC writes for the vault ("search first, read purpose/rules, never print secrets, confirm writes") is provider-neutral and should be emitted into whichever file the provider uses.
- **Per-agent projects and rules:** keep each agent's instructions, memory and projects in its own home (`/home/<agent>/memory`, `…/work`) and give it its own vault principal, so agents in the same CT or VM can have different options, rules and secrets.

## Backup, restore, uninstall

- `aioc backup` includes the encrypted `vault.enc` (useless without the passphrase). The agent-unlock key is **not** included: after a restore, unlock with the passphrase and run `aioc vault auto on`.
- The web UI can also download an encrypted copy (Settings → Backup).
- `aioc uninstall` / `aioc vault remove` ask separately whether to delete the vault data.

## Security notes

| What | How |
|---|---|
| At rest | AES-256-GCM; key wrapped with scrypt(passphrase) and, if enabled, with the agent-unlock key. Data directory `0700`, owned by the `vault` user. |
| Web UI | HTTPS, allowed networks only (`allow` in the config), session cookie `HttpOnly; Secure; SameSite=Strict`, CSRF token on every write, strict CSP, rate-limited unlock. |
| Agent access | Unix socket `0660`; policy by uid; secrets reach commands through environment/files, never through output. |
| Audit | `vault audit` and the web UI list who did what. **Values are never logged.** |
| Limits | While unlocked, the key is in the daemon's memory. In `full`/`fullauto` the agent has sudo and is root in the CT: it can read the daemon's memory and the agent-unlock key, so the vault's policy and the command guards are guard rails there, not a hard boundary (same as the `pve-api` wrapper). In `sandbox` (no sudo) the file permissions are a real boundary. |
| Forgotten passphrase | Unrecoverable by design. Keep it somewhere offline. |

## Files

| Path | Purpose |
|---|---|
| `/opt/vault/` | Daemon (`vaultd.py`), CLI (`vault`), MCP server (`vault-mcp`), client module, web UI, translations, host helper. |
| `/etc/vault/config.json` | Bind address, port, allowed networks, language (`en`/`es`), agent user. Edit and `aioc vault restart`. |
| `/etc/vault/tls.{crt,key}` | Self-signed certificate (10 years). |
| `/var/lib/vault/` | `vault.enc`, daily encrypted copies, `audit.log`, `agent.key` (agent-unlock key, local mode). |
| `vaultd.service` | systemd unit (hardened, restarts on failure). |

Tests: `python3 vault/tests/test_vault.py` (standard library only).


## Vault network (master and linked vaults)

A vault can be linked to a **master vault** (another AIOC installed as *Vault master only*, with no AI agent). The client keeps its own vault and also gets a read-only mirror of what the master shares with it, as `@master/name` and, by policy, under the bare name.

```bash
# on the master (root): spaces and rights per client
vault master                         # status: spaces and clients
vault master space red 'red/*'       # a space = a set of name patterns
vault master grant <client> red read # none | read | write (phase 1 serves read)
# on a client (root): link once; the master passphrase is typed once and not stored
vault link 192.168.1.50 [--policy local-first|master-first|mirror|local-only]
vault sync                           # state; also shown by `vault status`
vault sync policy master-first       # change how names are resolved
vault sync apply | skip              # after the master was down: apply or skip the pending changes
vault unlink
```
Design, trust model and the remaining phases: `docs/VAULT-SYNC.md`.
