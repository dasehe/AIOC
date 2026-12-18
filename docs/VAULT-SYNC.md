# Vault network: master vault, sync and sharing (design proposal)

Status: **phase 1 implemented** (identity, enrolment, signed snapshot, read-only mirror, policies, rights per space, outage handling, CLI, installer); phases 2-4 are still proposals. It extends the per-container vault (`docs/VAULT.md`) so several AIOC containers can share secrets in the ways below, without giving up the current rule that *every container keeps working with only its own vault*.

## What we want

| # | Case | Example |
|---|---|---|
| A | Several containers use **the same records** | vAIOC and vAIOC2 both need `red/router` |
| B | Each container has **its own vault** but also **receives** records from a master | a lab CT keeps its own tests and gets `proxmox/*` from the master |
| C | Containers **share some records with each other** while keeping **separate vaults** | two CTs share `lab/dllm-*` only |
| D | The **master is the only vault**; the container stores nothing | a throw-away CT that just reads from the master |

## Model

Every vault has an identity (`vault_id`, a display name and an Ed25519 key kept *inside* the encrypted vault). A vault can play two roles at the same time:

- **hub** (master): serves *spaces* to other vaults;
- **leaf**: connects to one or more hubs.

```
                 ┌─────────── master vault (hub) ───────────┐
                 │ spaces:  red · proxmox · lab-shared · …  │
                 └───────▲──────────────▲──────────────▲────┘
        mirror (pull)    │   proxy      │   mirror+push│
                 ┌───────┴───┐   ┌──────┴────┐   ┌─────┴─────┐
                 │ vAIOC     │   │ vAIOC3    │   │ vAIOC2    │
                 │ own+copy  │   │ no store  │   │ own+copy  │
                 └───────────┘   └───────────┘   └───────────┘
```

**Spaces.** The hub groups entries into spaces (a space is a set of names, e.g. `red/*`). Access is granted **per leaf and per space**: `read` or `read+write`. This is the single mechanism behind all four cases:

| Case | Setup |
|---|---|
| A | leaves subscribe to the same space (`mirror` or `proxy`) |
| B | leaf keeps local entries and subscribes `mirror` to some spaces (read-only copy) |
| C | a space granted only to the leaves that must share it, both with `read+write`; everything else stays local |
| D | leaf runs in `remote-only`: its socket and `vault` CLI forward to the hub, nothing is stored |

**Per-space mode on the leaf**

| Mode | Data | If the hub is down | Writes |
|---|---|---|---|
| `mirror` | encrypted copy inside the leaf vault, refreshed by sync | keeps working with the last copy | read-only (or pushed if `read+write`) |
| `proxy` | none (optional short cache) | fails, or serves stale cache with a warning | go to the hub |
| `remote-only` | none, whole vault | fails | go to the hub |

**Names.** Remote entries appear under the hub's prefix so they never collide with local ones: `@master/red/router`. References keep working unchanged (`vault://@master/red/router#secret`, `{{vault:@master/red/router#secret}}`). A local entry is never overwritten by a remote one; an optional alias maps `red/router` to `@master/red/router`.

**Rules and policy still apply on both sides.** The hub decides which *leaf* may read a space; each leaf's own policy decides which *local user/agent* may read `@master/*`. Global rules from the hub arrive as a read-only layer; the stricter one wins. Every read, write and sync is audited on both sides without values (actor `leaf:vAIOC2`).

## Trust and enrolment

1. On the hub the owner creates an **enrolment token** (single use, expires in 15 min) and picks the spaces and rights for that leaf.
2. On the leaf the owner runs `vault link https://hub:8443 <token>` (or pastes it in the web UI). The leaf **shows the hub certificate fingerprint** and the owner confirms it (pinned from then on, same idea as SSH host keys).
3. The leaf sends its public key; the hub stores it. From then on every sync request is **signed** (Ed25519 over method, path, body hash, timestamp and nonce), so a stolen network position gives nothing and replays are rejected.
4. Revoking a leaf in the hub UI stops it immediately. The leaf keeps whatever it already mirrored (the owner can purge it).

Transport reuses the existing HTTPS port (`/sync/v1/*`) and the existing allowed-networks list.

## Sync protocol (small and boring on purpose)

- Every entry carries `origin`, `rev` (monotonic per origin), `updated` and a tombstone flag for deletes.
- **Pull:** `GET /sync/v1/changes?space=…&since=<cursor>` returns changed entries and tombstones; the leaf applies them into its `@hub/` area. Poll every 60 s plus an optional long-poll, and "sync now".
- **Push** (only with `read+write`): `PUT /sync/v1/entry` with `base_rev`; if the hub moved on, it answers `409` and the conflict is shown in both web UIs (no silent merge; the hub's version wins until the owner decides).
- History (last 10 versions) stays per vault; deletes are kept as tombstones for 30 days.
- The leaf must be **unlocked** to apply sync. With agent auto-unlock it is autonomous after a reboot. The hub must be unlocked to serve; a hub in `agent auto-unlock` mode survives reboots.

## Security notes (be honest about them)

- The hub holds every shared secret in the clear while unlocked: **a hub compromise is the worst case.** Run it in a dedicated container, ideally with **no AI agent** (a "vault-only" install mode), restricted by firewall to the leaf IPs.
- A leaf that mirrors a space holds those secrets too: share the minimum, per space.
- Secrets are protected in transit by TLS with pinned certificates and signed requests; at rest each vault re-encrypts with its own key. We do not do end-to-end encryption between leaves (the hub is trusted).
- No secret ever appears in logs, process arguments or the audit log.

## How it would look for the user

- Installer: in the vault step, a choice **"own vault only (default) · connect to a master · be the master"**; `aioc vault hub` / `aioc vault link` afterwards.
- Hub web UI, tab **Network**: enrolled leaves, spaces, grants, tokens, last sync, conflicts.
- Leaf web UI, tab **Master**: hub URL and fingerprint, subscribed spaces with their mode, last sync, conflicts.
- Nothing changes for a container that does not link: it is exactly today's vault.

## Phases

| Phase | Content | Size |
|---|---|---|
| 0 | One-off copy between two vaults (done by hand through a pipe, 15 entries copied vAIOC → vAIOC2) | done |
| 1 | Identity, enrolment, signed API, **read-only mirror** (cases A and B) | medium |
| 2 | Spaces with grants, **push and conflicts** (case C), web UI tabs | medium |
| 3 | `proxy` and `remote-only` modes (case D) | medium |
| 4 | Installer wizard option, global rules propagation, tombstone expiry, docs and tests | small |

## Decisions taken by the owner (they override anything above that differs)

1. **The master is an AIOC container installed in "Vault master only" mode**: the installer sets up the vault (web UI, sync API, audit) and **no AI agent**. The installer of an AIOC *with* an agent offers "own vault only · link to a master", and for the link it asks for the **master's IP and its password once** (not stored) to make the first connection; after that the leaf has its own signed key (replaces the enrolment token for the guided path; the token stays as the manual path).
2. **Sync is configured on each client vault** (see "Client resolution policy").
3. **Rights are set on the master, per client:** `none` (no access) · `read` (consult/mirror only) · `write` (may also push). Per space, as designed above.
4. **Conflicts follow what is configured; when it is not clear, the end user is asked.**
5. **If the master is down** and the client has a local vault, the client **keeps working with its local vault, warns that the master is down**, and when the master is back it **asks whether to update the data** (only if there is something to update and the client has the rights).

## Resulting design details

### Client resolution policy (per space or prefix, set on the client)

| Policy | Lookup order | Typical use |
|---|---|---|
| `local-only` | local | no link for this space |
| `local-first` | local, then master if the name is missing locally | own vault, master as a fallback |
| `master-first` | master, then local if the master is unreachable or the name is missing | master is the source of truth |
| `master-only` | master only (no local store for it) | case D |
| `mirror` | local copy refreshed from the master (read-only) | case B, works offline |

### Master: per-client rights

A table on the master: client (name, key fingerprint, last seen) × space → `none | read | write`. Default for a new client: **`none`** until the owner grants something. Revoking is immediate.

### Conflicts

Per client and space: `master-wins`, `local-wins`, `newest-wins` or **`ask` (default)**. With `ask`, or when a rule cannot decide (both sides changed, no timestamp order, different `origin`), the entry goes to a **pending list**: shown in the web UI of the client (and of the master if the push came from a client), `vault status` says "N conflicts pending", and the agent is told to ask the owner instead of choosing. Nothing is overwritten while a conflict is pending.

### Master down and back

1. **Down:** requests fall back to the local vault (policies `local-first`, `master-first`, `mirror`); `master-only` fails with a clear message. The client shows a **banner** (web UI, `vault status`, a line the agent is instructed to relay once: "master vault unreachable, using the local copy").
2. **Back:** the client compares and, if there are changes it may pull (or local changes it may push), **asks the owner** "master is back: update N entries? [review / update / skip]". Nothing changes silently; skipping keeps the local state and asks again later (never more than once per hour).

### Installer integration

- "Vault master only" is a third install type next to Claude and Antigravity (no agent, no `claude`/`agy` account, no Remote Control; vault + sync + the web UI; recommended resources 1 vCPU, 512 MB).
- In an AIOC with an agent, the vault step gets: *own vault only (default)* · *link to a master now* (IP + master password, once). Later: `aioc vault link` / `aioc vault unlink`, and the sync options in the web UI.

## Answers to the three small questions

1. **"Master password" = the master vault's passphrase** (the owner's web login), typed once; the owner also confirms the master's certificate fingerprint. Not stored.
2. **Default client policy: `local-first`**, and the user is **told it can be changed** (message at link time and in `vault status`). **The installer offers the choice** (`local-first` · `master-first` · `mirror` · `local-only`) so it can be left configured from the start.
3. **Updates are offered with every change, when it applies**: during normal operation changes from the master are applied as they arrive; after an outage the first batch is held and the owner is asked (`vault sync apply` / `skip`, or the web banner); on `skip` the question comes back with the next change (no hourly timer).

## Phase 1 scope (what is built first)

Master/leaf identity, owner-authenticated enrolment, signed snapshot API, per-client rights on the master (`none`/`read`/`write`; only `read` is served in phase 1), read-only mirror on the client with the resolution policies, outage handling and the "update?" question, `vault link|unlink|sync|master …` CLI, installer: "Vault master only" and "link to a master" in the vault step. Web UI tabs and push/conflicts follow in phase 2.
