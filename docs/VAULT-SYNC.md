# Vault network: master vault, sync and sharing (design proposal)

Status: **proposal, nothing implemented yet.** It extends the per-container vault (`docs/VAULT.md`) so several AIOC containers can share secrets in the ways below, without giving up the current rule that *every container keeps working with only its own vault*.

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

## Decisions we need from the owner

1. Will the master be a **dedicated container** without an AI agent? (recommended)
2. May leaves **write** to the master, or is the master the only place to edit?
3. Should the AI agent of a leaf see `@master/*` by default, or only what its policy allows explicitly?
4. In `proxy` mode, when the master is down: fail, or serve the last copy with a warning?
5. One master only, or can a leaf connect to **several** hubs (e.g. home and office)?
6. Conflicts: is "hub wins, owner resolves in the UI" acceptable?
