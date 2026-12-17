# vault — credential vault for an AIOC container

Small encrypted secret store. Secrets never live in chat, in plain-text files or in git.

- **At rest:** one file, AES-256-GCM, key derived with scrypt from a master passphrase that only the owner knows and that is **never written to disk**.
- **Owner:** HTTPS web UI (create, edit, history, audit, backup, per-service policy). Reachable only from the allowed networks.
- **Services and the agent:** Unix socket + `vault` CLI / `vaultclient.py`. Each system user (uid) is a *principal* with a policy: which entry names it may read, and whether it may write (`confirm` = only with the owner's confirmation).
- **Locked by default:** after a restart nothing can be read until the owner unlocks it in the web UI. Optional **agent unlock** (Settings, off by default): the service unlocks itself at start and authorised uids can run `vault unlock-agent`; see the trade-off in INTEGRATION.md.
- **Audit:** every read, use, write, denial and unlock is logged **without values**.

## Using secrets without ever printing them
```bash
vault status
vault list [--group red]
vault exec -e PW=router/admin#secret -- sshpass -e ssh admin@192.168.1.1     # injected as env var
vault render conf.tpl /run/myservice/conf                                     # fills {{vault:name#field}}, mode 600
vault set name --group g --username u --host h --secret-stdin --user-confirmed "owner said yes"   # confirmed writes
```
Python (stdlib only):
```python
import vaultclient
pw = vaultclient.get("router/admin")                 # field "secret"
url = vaultclient.resolve("vault://router/admin#host")
```
`vault://name#field` references and `{{vault:name#field}}` templates are the integration contract: a service's config holds the *reference*, never the value.

## Files
| Path | What |
|---|---|
| `vaultd.py` | daemon (web + socket) |
| `vault` | CLI |
| `vaultclient.py` | client library |
| `web/` | web UI (no inline JS, strict CSP) |
| `/etc/vault/config.json` | bind, port, allowed networks, TLS paths |
| `/var/lib/vault/` | `vault.enc`, rotating encrypted backups, `audit.log` |

## Limits (be honest about them)
- While unlocked, the key is in the daemon's memory: `root` in the CT or on the Proxmox host can read it.
- The agent (`claude`) can read whatever its policy allows; the policy limits blast radius, it does not make the agent untrusted.
- Forgotten passphrase = unrecoverable data (keep an offline copy of the passphrase).
