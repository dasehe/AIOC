# Step-by-step installation


## 0. Requirements

| What | Detail |
|---|---|
| Proxmox VE | 8.x or later (uses `pct`, `pveum`, the built-in firewall) |
| Container | Debian 12/13 or Ubuntu LTS, *unprivileged*, with internet access. See the minimum resources below |
| Claude account (if you pick Claude) | **Pro, Max, Team or Enterprise**. Remote Control does not work with API keys or `claude setup-token`. On Team/Enterprise an *Owner* must enable the Remote Control toggle in Claude Code admin settings |
| Antigravity account | A **Google account** with access to the Antigravity CLI. Remote Control must be available for it (an account or organisation setting can block it). Login: open the link on any device and paste the code |
| Container network | Outbound HTTPS to `api.anthropic.com`, `claude.ai` (and the download hosts it redirects to), `github.com` / `raw.githubusercontent.com`, and the Debian package mirrors |
| Clock | Synchronized (NTP) |


### Minimum resources of the container

| | Minimum | Recommended |
|---|---|---|
| vCPU | 1 | 2 |
| RAM | 768 MB (one conversation) | **1–2 GB**: the service uses ~120 MB and every simultaneous conversation ~200 MB (Claude Code) |
| Swap | none | 512 MB–1 GB |
| Disk | 6 GB | 8–16 GB (Claude Code ~250 MB, Antigravity CLI ~370 MB, plus your memory, workspace and vault) |
| Container type | unprivileged | unprivileged, `nesting=1` |
| Network | outbound HTTPS (443) to the AI provider, DNS | plus the Proxmox API (8006) and SSH (22) if you give it access |
| Simultaneous conversations | 2 (`AGENT_CAPACITY`) | raise it in `/etc/aioc/ct.conf` and give ~400 MB RAM per extra conversation |

Each AI agent gets **its own Linux account** (`claude` for Claude Code, `agy` for Antigravity) with its own home, memory (`~/memory`), workspace (`~/work`) and instructions file. Only one agent runs at a time; the installer warns you if the container has less than 700 MB of RAM.

## 1. Create the container

From the Proxmox GUI (*Create CT*) or the CLI on the host:

```bash
pveam update && pveam available --section system | grep debian
pveam download local debian-12-standard_<version>_amd64.tar.zst
pct create 300 local:vztmpl/debian-12-standard_<version>_amd64.tar.zst \
  --hostname aioc --unprivileged 1 --cores 1 --memory 768 --swap 512 \
  --rootfs local-lvm:8 --net0 name=eth0,bridge=vmbr0,ip=dhcp,firewall=1 \
  --onboot 1 --start 1
```

Recommended: put it on a **dedicated VLAN** and take a **snapshot** of the empty container (`pct snapshot 300 empty`).

## 2. Install

Enter the container as root (`pct enter 300`) and run:

```bash
apt-get update && apt-get install -y curl
curl -fsSL https://raw.githubusercontent.com/dasehe/AIOC/main/install.sh | bash
```

Variants:

- **Review before running**: `curl -fsSL …/install.sh -o install.sh`, read it, then `bash install.sh`.
- **Pin a version** (once a release tag exists): `curl -fsSL https://raw.githubusercontent.com/dasehe/AIOC/<tag>/install.sh | CB_REF=<tag> bash`
- **From a fork or private repo**: `CB_REPO=youruser/your-fork` and, if private, `GH_TOKEN=<read-only token>`.
- **Without `curl | bash`**: `git clone https://github.com/dasehe/AIOC /opt/aioc && /opt/aioc/aioc.sh install`.

`install.sh` installs git/curl/whiptail, downloads the repo into `/opt/aioc`, creates the `aioc` command and launches the wizard.

## 3. The wizard

The first and main question is the **mode**:

| Mode | What it means |
|---|---|
| **SANDBOX** | Claude works only inside the container. No Proxmox, no access to your machines, no `sudo`, no SSH. Local work is free; anything that can reach the network (downloads, package installs, web) **asks you first**. These are guard rails inside the CT; the real wall is the Proxmox firewall (section 6). |
| **FULL** | Everything allowed: `sudo`, install, download, connect. The wizard then goes through three steps (below). |
| **FULL AUTO** | **No restrictions and no confirmations**: everything in FULL, bypass-permissions mode, a `root@pam` API token and no blocked API paths. High risk: the wizard shows a warning you must accept (default *No*). See below. |

**FULL, step 1: Proxmox of this CT.** Answer *Yes*, give the Proxmox host IP and choose the user name (default `claude`), the group (default `AI-Administrators`) and the permissions the group gets **if it has to be created** (default: maximum, full admin like root). Then type a Proxmox **admin login once** (e.g. `root@pam` + password). AIOC creates the user, the group (an existing group is never changed), an API token and an SSH key. Root is not used again and its password is never stored. Because the permissions live on the group, you can narrow them whenever you like in the Proxmox UI (*Datacenter → Permissions*), and Proxmox always enforces what the group has.

**FULL, step 2: other machines over SSH.** For each machine give its IP, an **admin account + password** of that machine (used once, never stored) and the name of the user to create for Claude. AIOC creates that user, installs the CT's key and tests the login. **If the machine is a Proxmox**, AIOC detects it and also creates there the user, the group `AI-Administrators` and an API token (with its own certificate), so Claude manages it like the local one; permissions can be edited later in that host's UI.

**FULL, step 3: link your account** (section 4).

**FULL AUTO.** After accepting the warning there are two steps. *1/2 Proxmox*: give the Proxmox host IP and type the **root login (`root@pam`)** once; AIOC creates an API token for `root@pam` with privilege separation off (all of root's permissions; Proxmox still refuses a few root-only operations to API tokens, e.g. LXC feature flags such as `keyctl` and the batch `execute` endpoint, which the root SSH key covers through `pct`/`pvesh` on the host) and, if you accept, installs this CT's key for root on the host. The password is not stored. Newer Proxmox versions do not serve their root CA over HTTP, so AIOC reads `/etc/pve/pve-root-ca.pem` over SSH as root (you confirm the host key) and checks the node certificate before sending the password; if the certificate does not match the host (for example after an IP change), it warns and offers the usual menu: regenerate it on the host with `pvecm updatecerts --force`, give a CA file, or skip verification. *2/2 Other machines*: same as FULL step 2, with passwordless sudo by default; on a Proxmox host it creates a `root@pam` token. You can skip it and add machines later from the session chat: Claude asks for the host, an admin user and its password and runs `aioc ssh-add`, which uses the password once and stores only the target. Revoke the Proxmox token with `aioc pve-revoke` (it never deletes `root@pam` itself).

Everything else (security checkboxes, linking mode, other ways to give a Proxmox login) is under `aioc reconfigure`.

Security options available there: confirm before acting, forbid bypass mode, managed permission rules only, audit log, automatic security updates, network tools, and persistent memory, and the credential vault (on by default; the wizard asks for its master passphrase and whether it unlocks itself after a reboot, see [VAULT.md](VAULT.md)).

## 4. Link your Claude account

The wizard offers it at the end (or run `aioc link`):

1. Open the login URL shown, sign in (claude.ai option) and paste the code.
2. Accept the Remote Control and directory-trust prompts.
3. As soon as it says **Connected**, AIOC closes that setup session by itself (about 4 seconds later; pressing **Ctrl+C** once also works) and starts the `aioc` service, which keeps the session alive and restarts with the container.
4. Open [claude.ai/code](https://claude.ai/code) or the Claude app → the session appears under the container's hostname.

On Team/Enterprise you can also use `runner` mode (self-hosted environment, beta in Claude Code); pick it in the wizard and paste the environment key.

## 5. Grant Proxmox API access (optional)

The wizard offers four ways to give Claude its own Proxmox login:

0. **Guided (recommended):** you type a Proxmox admin login **once** (e.g. `root@pam` + its password). AIOC then: creates the Linux account `claude` on the Proxmox host and the Proxmox user `claude@pam`; creates the group **`AI-Administrators`** and puts the user in it; gives the group its initial role on `/` (**Administrator**, like root, or a narrower one: your choice at the wizard); creates an API token that **inherits the group's permissions** (no separate ACL); and installs the CT's SSH key for `claude@<proxmox-ip>` (and adds it as an SSH target). From then on AIOC uses only `claude`; root's password is never stored. Because the permissions live on the group, you can restrict them any time in the Proxmox UI (*Datacenter → Permissions*: change the group's role, switch `/` to a pool, etc.) and AIOC will never overwrite your changes when you re-run the wizard. `aioc pve-revoke` deletes this CT's token (and the user if no other CT uses it). Several CTs can share the user: each gets its own token (`aioc-<hostname>`).

1. **Existing user + password**: you create a user in the GUI (realm *Proxmox VE authentication server*, a password is required there), give it the permissions you want (*Permissions → Add → User Permission*) and AIOC asks for its name (`claude@pve`) and password. No 2FA on that user. The password is stored only in the CT, readable by the `pvebridge` user (and by Claude in `full`, where it has sudo).
2. **Existing API token** (preferred: revocable, can be scoped independently): paste `user@pve!id=secret`, or follow the manual steps below.
3. **Automatic**: AIOC creates user + token using an admin login you type once.

**Automatic:** choose *Proxmox access* in the wizard (or `aioc reconfigure` → *Proxmox access*), pick the level, the node IP and the scope (`/`, `/pool/NAME` or `/vms/ID`), and answer *Yes* to "create automatically". The installer downloads the Proxmox CA (you verify its fingerprint), asks for a Proxmox **admin login once** (e.g. `root@pam`; accounts with 2FA are not supported, use another admin or the manual way), then creates the user `claude-<hostname>@pve`, the role (`PVEAuditor`, `ClaudeOperator` or `ClaudeAdmin`), the token and the ACL, and stores the token for `pve-api`. The admin password is never stored. Running it again rotates the token.

**Realm `@pve` or `@pam`:** in *automatic* and *token* modes the wizard asks which realm the user lives in. `pve` (default) has no Linux account. `pam` is a real Linux account on the Proxmox host (`claude-<hostname>`, lowercase), needed if you also want to SSH into the host as that user. For `pam`, AIOC creates the Linux account on the host for you: with the admin login `root@pam` it connects over SSH once (you confirm the host key; the password is not stored), runs `useradd` and, if you ask, sets the account password. With any other admin login it prints the two commands to run on the host. Re-running `aioc reconfigure` → *Proxmox access* re-checks the account, lets you reset its password and rotates the token; `aioc pve-revoke` removes the Proxmox user and offers to delete the Linux account. With *existing user + password* you can type any user, e.g. `claude@pam`.

**Manual:** `aioc pve-cmds` prints the `pveum` commands to run on the Proxmox host; paste the token (`user@pve!id=secret`) when asked.

**Manual from the web GUI** (the user must be in the *Proxmox VE authentication server* realm, i.e. `@pve`; no Linux account is needed):
1. *Datacenter → Permissions → Users → Add*: name `claude-<hostname>`, realm *Proxmox VE authentication server*, no password.
2. *Permissions → API Tokens → Add*: that user, Token ID `bridge`, keep **Privilege Separation** ticked. Copy the secret (shown once). The token to paste in AIOC is `claude-<hostname>@pve!bridge=<secret>`.
3. *Permissions → Add → API Token Permission*: path (`/` or a pool/VM), the token, and the role (`PVEAuditor` for read-only; for operator/admin first create the role under *Permissions → Roles* with the privileges printed by `aioc pve-cmds`).

If the certificate cannot be verified, the installer offers to read `pve-root-ca.pem` from a file you copy to the CT, or to skip verification (home LAN only).

Test: `aioc status` (should show the API version). Remove the Proxmox user later with `aioc pve-revoke` (also offered by `aioc uninstall`).

## 5a. SSH into other machines (optional)

`aioc reconfigure` → *SSH into your network* → **Add a target** → enter the machine's IP, then choose how AIOC gets access:

1. **Create a dedicated user** (recommended): you give an **admin account of that machine** (`root`, or a user with `sudo`) and its password, plus the **name of the new user** (default `claude`). AIOC logs in **once**, creates that user (no password login), installs this CT's SSH key for it and, only if you say yes, gives it passwordless sudo. The admin password is used in memory and never stored. Claude then connects as the new user, never as the admin.
2. **Existing account + its password**: AIOC installs the CT's key on that account with `ssh-copy-id`, once.
3. **Already trusts the key**: nothing to do; AIOC prints the public key to paste into the target's `~/.ssh/authorized_keys`.

Before touching anything AIOC reads the machine's host keys (RSA, ECDSA and ED25519) and shows the fingerprint for you to confirm. At the end it **tests the login** and prints one line per target (`✓ key login works` or `✗` with the reason, e.g. SSH not running or port 22 blocked by the firewall).

The key is installed with `no-agent-forwarding,no-port-forwarding,no-X11-forwarding`. Because the CT gets its IP by DHCP, a `from="…"` restriction is optional. Revoke access by deleting the user AIOC created, or the line ending in `aioc@<hostname>` in `authorized_keys`. In `sandbox`, Claude only gets SSH if you enable it here.

## 5c. Local AI: Ollama / LM Studio (optional)

The wizard (and `aioc reconfigure` > *Local AI*) can connect a model running on your own hardware. Claude then uses it with `local-ai`:

- `local-ai ask "prompt" -f file` — one-shot answer from the local model (`-f -` reads stdin).
- `local-ai agent "task"` — the local model works as an agent in `~/work`, with the same environment and permissions as Claude.

Requirements: Ollama ≥ 0.14 or LM Studio ≥ 0.4.1 (both expose the Anthropic-compatible `/v1/messages`), listening on the LAN (Ollama: `OLLAMA_HOST=0.0.0.0`; LM Studio: *Serve on local network*), and the CT firewall allowing `IP:11434` (Ollama) or `IP:1234` (LM Studio). For `agent`, use a tool-calling model with ≥ 32K context (e.g. `qwen3-coder`, `gpt-oss:20b`).

Content sent with `local-ai` is processed on your hardware, but whatever `local-ai` returns to Claude goes to the cloud like any other output.

## 5b. Verify the installation

Open the container's session and ask it to run the checklist in [DIAGNOSTIC.md](DIAGNOSTIC.md) (environment, network boundary, Proxmox API and permissions). When it reports GOOD, take a snapshot (`pct snapshot <CTID> aioc-ok`).

## 6. Restrict the container's network (strongly recommended)

The Proxmox firewall is the real boundary. Enable the firewall at **Datacenter** level and on the container, then define rules. Example for a container that only needs Internet and the Proxmox API (`/etc/pve/firewall/<CTID>.fw`):

```
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
dhcp: 1

[RULES]
OUT ACCEPT -p udp -dport 53 -dest 192.168.1.1     # your DNS
OUT ACCEPT -p tcp -dport 53 -dest 192.168.1.1
OUT ACCEPT -p udp -dport 123                        # NTP
OUT ACCEPT -p tcp -dport 8006 -dest 192.168.1.10    # Proxmox API (if you grant access)
OUT DROP -dest 10.0.0.0/8
OUT DROP -dest 172.16.0.0/12
OUT DROP -dest 192.168.0.0/16
OUT ACCEPT -p tcp -dport 443
OUT ACCEPT -p tcp -dport 80
```

Add `OUT ACCEPT -dest <IP> -p tcp -dport <port>` **before** the `DROP` lines for every host on your network you want Claude to reach. Be careful when enabling the datacenter firewall if you administer from another subnet.

## 7. Maintenance

| Action | Command |
|---|---|
| Check status | `aioc status` |
| Change environment, access or security | `aioc reconfigure` |
| Switch Claude account | `aioc relink` |
| Update to the latest version | `aioc update` |
| Edit your instructions for Claude | `aioc memory` |
| Cut everything now | `aioc lockdown` (and `unlock`) |
| Uninstall | `aioc uninstall` (also deletes the memory; revoke the token in Proxmox and the session at claude.ai) |
