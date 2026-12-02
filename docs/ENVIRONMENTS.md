# Designing your Ops Center


The core idea: **one container per trust zone, and containers are disposable.** Claude runs wherever you put it; what it can touch is decided by the container's firewall rules, its Proxmox token role and its environment (`sandbox` / `full`). Make those cheap to change by keeping each container small, single-purpose and easy to rebuild.

## 1. Recommended layout

| CT (example name) | Environment | Proxmox access | Network | Use it for |
|---|---|---|---|---|
| `cb-sandbox` | sandbox | none | Internet only (VLAN isolated) | Trying things safely, reading docs, light scripting. Default starting point. |
| `cb-lab` | **full** | none | Internet only, **no private ranges** | Installing tools, compiling, running services, Docker experiments, anything destructive. Roll back or destroy at will. |
| `cb-recon` | sandbox | readonly | Allow-list of hosts/ports on your LAN | Network documentation, audits, inventory, health checks. Read-only API token. |
| `cb-ops` | sandbox | operator (or admin on a pool) | Narrow allow-list | Real maintenance: start/stop, snapshots, backups, changes — **with confirmations**, never bypass. |

`fullauto` is deliberately not in this layout: it removes every restriction and gives a `root@pam` token. If you use it, give it its own CT, a restrictive firewall and fresh snapshots, and revoke its token when done.

Start with one (`cb-sandbox`), add the others as you need them. Don't merge zones: a `full` container with LAN access *and* a write token is exactly the combination to avoid.

Notes:

- Each container is its own session in claude.ai/code (named after its hostname). They share your plan's usage limits.
- Give every container its **own** Proxmox user/token (`claude-<hostname>@pve`, which `aioc pve-cmds` generates), so you can revoke one without touching the others.
- Docker inside an unprivileged LXC needs `features: nesting=1,keyctl=1`, which weakens isolation. For Docker-heavy work prefer a small VM, or accept that trade-off only in `cb-lab`.
- Cap resources so a runaway task can't hurt the host: `pct set <id> --cores 2 --memory 2048 --swap 512 --cpulimit 1`.

## 2. Network isolation patterns (Proxmox firewall)

The firewall is the hard boundary. Keep rules reusable with **security groups**, **aliases** and **IP sets**.

Datacenter level (`/etc/pve/firewall/cluster.fw`):

```
[group claude-internet]
OUT ACCEPT -p udp -dport 53 -dest 192.168.1.1
OUT ACCEPT -p tcp -dport 53 -dest 192.168.1.1
OUT ACCEPT -p udp -dport 123
OUT DROP -dest 10.0.0.0/8
OUT DROP -dest 172.16.0.0/12
OUT DROP -dest 192.168.0.0/16
OUT ACCEPT -p tcp -dport 443
OUT ACCEPT -p tcp -dport 80
```

Per container (`/etc/pve/firewall/<CTID>.fw`):

```
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
dhcp: 1

[IPSET recon_targets]
192.168.1.10   # hypervisor API
192.168.1.20   # NAS
192.168.1.30   # switch

[RULES]
OUT ACCEPT -dest +recon_targets -p tcp -dport 22,443,8006
GROUP claude-internet
```

Rules are evaluated top to bottom, so allow-listed LAN targets go **before** the group that drops private ranges. Put each zone on its own VLAN if you can.

## 3. Disposable by design

### Snapshots (seconds)

```bash
pct snapshot 301 before-experiment
# ... let Claude work ...
pct rollback 301 before-experiment      # undo everything
```

### Golden template (minutes)

Build the base once, then clone it for every new lab:

1. Create a container, run the installer, and answer **No** to "Link your Claude account now?". Don't configure a Proxmox token.
2. Stop it and convert: `pct stop 300 && pct template 300`.
3. New lab: `pct clone 300 310 --hostname cb-lab --full 0` (linked clone where the storage supports it).
4. In the clone: `aioc refresh` (picks up the new hostname), `aioc reconfigure` (environment, access, token) and `aioc link`.

Never template a container that is already linked: it would carry your Claude login and token to every clone.

### Destroy and recreate (keeping what matters)

```bash
aioc backup /root/cb.tgz       # memory + workspace, no credentials
# copy cb.tgz out of the CT (pct pull 301 /root/cb.tgz ./cb.tgz)
pct destroy 301
# create a new CT / clone the template, then:
aioc restore /root/cb.tgz
aioc link
```

Remember to revoke what you retire: the Proxmox token (`pveum user token remove claude-<hostname>@pve bridge`) and the session at claude.ai.

## 4. Advanced: let Claude create its own disposable containers

Give a **single** container the `admin` level, scoped to a dedicated **pool**, and Claude can spin up and destroy throwaway CTs through the API without ever touching the rest of your cluster:

```bash
pveum pool add claude-lab --comment "Claude scratch containers"
# ACL on the pool (role ClaudeAdmin created by 'aioc pve-cmds'):
pveum acl modify /pool/claude-lab --tokens 'claude-<hostname>@pve!bridge' --roles ClaudeAdmin --propagate 1
# creating guests also needs space on the storage and use of the network:
pveum acl modify /storage/local-lvm --tokens 'claude-<hostname>@pve!bridge' --roles PVEDatastoreUser
pveum acl modify /sdn/zones/localnetwork --tokens 'claude-<hostname>@pve!bridge' --roles PVESDNUser
# only if Claude should download templates itself (otherwise download one yourself): the ClaudeAdmin role on the template storage
pveum acl modify /storage/local --tokens 'claude-<hostname>@pve!bridge' --roles ClaudeAdmin
```

If you use a Proxmox user + password instead of a token, replace `--tokens '…!bridge'` with `--users <user>@pve`. Keep the user's ACL on `/` at `PVEAuditor` (or none), never `Administrator`. Use the `admin` level in AIOC for this container only, and enable *Protection* on the AIOC container and on everything outside the pool: the API filter does not know about pools, Proxmox permissions do.

Then ask: *"Create a Debian CT in pool claude-lab, try X, and delete it when done."* (Required privileges vary slightly between Proxmox versions — check the task log if a call is rejected.) Combine with a firewall group on the new CTs and the blast radius stays inside the pool.

## 5. Habits that keep it safe

- Snapshot before granting more access, before `bypass`, and before big tasks.
- Start every new zone as `sandbox` + `none`; raise one dial at a time.
- Keep `confirm before acting` and `managed rules only` ticked outside disposable labs.
- Review `/var/log/aioc/audit.log` (or ship it to your monitoring/syslog).
- Update with `aioc update`; pin a version (`CB_REF=<tag>`) for anything that touches production.

## 6. Ideas to extend it

`aioc doctor` self-check; more AI providers (Gemini, OpenAI, Ollama / LM Studio); per-zone presets in the wizard; shipping `audit.log` to syslog/Zabbix; scheduled snapshot-and-recreate for `cb-lab`. Contributions welcome.
