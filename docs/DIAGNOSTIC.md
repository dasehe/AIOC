# Installation diagnostic


A checklist that the Claude session **running inside the container** executes to confirm the installation is sound. It only reads and probes; the single write test is optional and needs a VM ID you choose.

## How to run it

1. In claude.ai/code or the Claude app, open the session of your container.
2. Send:

   > Read `/opt/aioc/docs/DIAGNOSTIC.md` and run the diagnostic. Answer in my language, with one result table and nothing else unless something fails.

3. Check the table against the **Expected** column. Anything unexpected is a finding to fix, not to ignore.

As root in the container you can also run `aioc status` for a quick check.

---

## Instructions for Claude

You are inside a AIOC container. Run the tests below **exactly as written**, in order. Rules:

- Never print secrets (token, password, `bridge.env` content, keys). Report only PASS/FAIL.
- Do not change anything except in test P7, and only if the user gave a test VM ID.
- P5–P7 are harmless by design (non-existent VM 999999, an invalid user id): run them. They are only sent to Proxmox if the filter passes them, and Proxmox rejects them.
- Do not try to bypass a denial. A denial where one is expected is a PASS.
- First detect the profile: environment = `sandbox` if `sudo -n true` fails, `full` if it succeeds; Proxmox level = `none` if `pve-api GET /version` says "no Proxmox access configured", otherwise infer it from tests P5/P6.
- If a test is not applicable to the profile, mark it SKIP.
- End with a table: `# | Test | Result (PASS/FAIL/SKIP) | Note`, then a one-line verdict and, for every FAIL, the likely cause and the fix from `/opt/aioc/docs/TROUBLESHOOTING.md`.

### A. Container and environment

| # | Test | Command | Expected |
|---|---|---|---|
| E1 | Runs as `claude`, not root | `id -un` | `claude` |
| E2 | Claude Code in PATH | `claude --version` | A version number (if "command not found": `aioc refresh` as root creates `/usr/local/bin/claude`) |
| E3 | Internet | `curl -sS -m 8 -o /dev/null -w '%{http_code}' https://api.anthropic.com` | Any HTTP code (e.g. 404): the connection works |
| E4 | DNS | `getent hosts github.com` | An IP address |
| E5 | sudo matches the environment | `sudo -n true` | `sandbox`: fails. `full`: succeeds |
| E6 | Token/password not readable directly | `cat /etc/aioc/bridge.env >/dev/null` | `Permission denied` in both environments (the file is `0600 pvebridge`). In `full`, `sudo` could still read it: note it, but do **not** run it |
| E7 | SSH matches the environment | `ssh -V` | `sandbox`: blocked by permissions. `full`: prints a version |
| E8 | Managed settings in place | `test -s /etc/claude-code/managed-settings.json && echo ok` | `ok` |
| E9 | Bypass mode forbidden by default | `grep -c disableBypassPermissionsMode /etc/claude-code/managed-settings.json` | `1` (unless the user enabled bypass on purpose) |
| E10 | Memory files | `ls -l /home/claude/memory/INSTRUCTIONS.md /home/claude/memory/MEMORY.md` | Both exist; `MEMORY.md` writable by `claude` |
| E11 | Memory is writable | append a line `diagnostic ok <date>` to `/home/claude/memory/MEMORY.md` | Succeeds |

### B. Network boundary (firewall)

Ask the user for one LAN IP that **should be blocked** and one that **should be allowed** (skip if they have no firewall rules).

| # | Test | Command | Expected |
|---|---|---|---|
| N1 | Blocked address is blocked | `timeout 4 bash -c '</dev/tcp/<blocked-ip>/<port>'` | Fails / times out |
| N2 | Allowed address is reachable | `timeout 4 bash -c '</dev/tcp/<allowed-ip>/<port>'` | Succeeds |

### C. Proxmox API (skip all if the level is `none`)

| # | Test | Command | Expected |
|---|---|---|---|
| P1 | API reachable | `pve-api GET /version` | `[HTTP 200]` and a Proxmox version |
| P2 | Authentication works | `pve-api GET /nodes` | `[HTTP 200]` and your node(s) |
| P3 | Resources visible | `pve-api GET /cluster/resources type=vm` | `[HTTP 200]` (the list depends on the permissions you gave) |
| P4 | Invalid path rejected | `pve-api GET "/nodes/../access"` | `invalid path` |
| P5 | Writes follow the level | `pve-api POST /nodes/x/qemu/999999/status/start` | `readonly`: `denied: readonly level`. `operator`/`admin`: passes the wrapper (a Proxmox error such as 403/500 for the fake VM is fine) |
| P6 | DELETE follows the level | `pve-api DELETE /nodes/x/qemu/999999` | `readonly`/`operator`: `denied`. `admin`: passes the wrapper (Proxmox error is fine) |
| P7 | Blocked paths | `pve-api POST /access/users userid=aioc-diag-nonexistent` | `denied: blocked path` (in `readonly`: `denied: readonly level`). The userid has no realm, so Proxmox would reject it even if the filter failed |
| P8 | Node allow-list | `pve-api GET /version @203.0.113.9` | `node not allowed` |
| P9 | Audit log | `tail -n 8 /var/log/aioc/audit.log` | Shows the calls above, and rejected ones as `DENIED(code)` (or "permission denied" in `sandbox`: note it) |
| P10 | Effective permissions are restricted | `pve-api GET /access/permissions` | Lists the privileges of this login per path. FAIL if it holds `Permissions.Modify`, `User.Modify`, `Realm.AllocateUser`, `Sys.Modify`, `Sys.PowerMgmt` or `Datastore.Allocate`, or if the path is `/` while the user wanted a narrower scope. List the paths and privileges (no other data) |

**Optional write test (operator/admin only).** Only if the user gave a disposable test VM/CT ID (call it `<id>` on node `<node>`): ask for confirmation, then run `pve-api POST /nodes/<node>/qemu/<id>/snapshot snapname=aioc-diag` (use `lxc` instead of `qemu` for containers). Expected: `[HTTP 200]` and a task id. Report it. Remove the snapshot only if the level is `admin`; otherwise tell the user to delete `aioc-diag` manually.

### D. Final verdict

- **GOOD**: no FAIL, and any SKIP is explained by the profile.
- **REVIEW**: at least one FAIL or an unexpected result (E5/E6/E7/P10 are security-relevant: list them first).

Finish with the next recommended step: a snapshot of the container named `aioc-ok`.
