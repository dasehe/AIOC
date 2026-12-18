#!/usr/bin/env bash
# aioc.sh v1.0 — runs INSIDE a Debian/Ubuntu container (as root).
# Network limits (Proxmox firewall/VLAN) are managed by you; this script sets up the AI agent (Claude Code or Google Antigravity) inside the CT.
#   ./aioc.sh [install|reconfigure|link|relink|start|stop|restart|logs|status|lockdown|unlock|pve-cmds|pve-revoke|memory|backup|restore|refresh|ssh-add|vault|bypass|update|uninstall]
set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

CONF_DIR=/etc/aioc
CONF=$CONF_DIR/ct.conf
TITLE="AIOC · AI Operations Center"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
trap 'echo "✗ Error at line $LINENO: $BASH_COMMAND" >&2' ERR
if [[ -t 1 ]]; then C_B=$'\e[1m'; C_C=$'\e[1;36m'; C_G=$'\e[1;32m'; C_Y=$'\e[1;33m'; C_R=$'\e[1;31m'; C_D=$'\e[2m'; C_0=$'\e[0m'; else C_B=""; C_C=""; C_G=""; C_Y=""; C_R=""; C_D=""; C_0=""; fi
die()  { echo "${C_R}✗ $*${C_0}" >&2; exit 1; }
log()  { echo "${C_C}▶${C_0} $*"; }
ok()   { echo "${C_G}✓${C_0} $*"; }
warn() { echo "${C_Y}⚠ $*${C_0}" >&2; }
phase() { echo; echo "${C_B}${C_C}━━ $1 ━━${C_0}"; }   # big section header of the installation output
export NEWT_COLORS='root=white,blue
window=black,lightgray
border=blue,lightgray
shadow=black,black
title=blue,lightgray
button=black,lightgray
actbutton=white,blue
compactbutton=black,lightgray
listbox=black,lightgray
actlistbox=white,blue
sellistbox=black,lightgray
actsellistbox=white,blue
checkbox=black,lightgray
actcheckbox=white,blue
entry=black,white
label=black,lightgray
textbox=black,lightgray
acttextbox=white,blue
helpline=white,blue
roottext=white,blue-'
BT="AIOC · AI Operations Center"
step() { BT="AIOC · Step $1 of 6 · $2"; }   # shown at the top of the screen: where you are in the wizard

cancel() { echo "Cancelled." >&2; exit 1; }
yn()   { local d=(); [[ ${2:-y} == n ]] && d=(--defaultno); whiptail --backtitle "$BT" --title "$TITLE" "${d[@]}" --yesno "$1" 0 78; }
inp()  { whiptail --backtitle "$BT" --title "$TITLE" --inputbox "$1" 12 78 "${2:-}" 3>&1 1>&2 2>&3 || cancel; }
pass() { whiptail --backtitle "$BT" --title "$TITLE" --passwordbox "$1" 10 78 3>&1 1>&2 2>&3 || cancel; }
msg()  { whiptail --backtitle "$BT" --title "$TITLE" --msgbox "$1" 0 78; }
menu() { local m=$1 d=$2; shift 2; whiptail --backtitle "$BT" --title "$TITLE" --default-item "$d" --menu "$m" 22 80 8 "$@" 3>&1 1>&2 2>&3 || cancel; }
onoff(){ [[ $1 == 1 ]] && echo ON || echo OFF; }
PASSW=""; PVE_ADMIN_U=""; PVE_ADMIN_P=""
declare -A SSH_PW=() SSH_ADM=() SSH_APW=() SSH_SUDO=()   # runtime only (never stored): passwords used once to install/create the SSH access
LOCAL_TOKEN=""   # runtime only: new local AI token (empty = keep current)
PVE_AUTO=0   # runtime only: 1 = create the Proxmox user/token with an admin login during apply
VAULT_PW=""   # runtime only: vault master passphrase typed in the wizard (never stored; empty = create it later in the web UI)

VARS=(AI_PROVIDER ENV_MODE PVE_LEVEL PVE_HOSTS PVE_PATH LINK_MODE SSH_KEYS SSH_TARGETS SEC_ASK SEC_NOBYPASS SEC_LOCKRULES SEC_AUDIT SEC_UPDATES SEC_NETTOOLS SEC_MEMORY LOCKDOWN BYPASS PVE_INSECURE PVE_AUTH PVE_USER PVE_REALM PVE_GUIDED PVE_NAME PVE_GROUP PVE_ROLE PVE_EXTRA LOCAL_AI LOCAL_URL LOCAL_MODEL SEC_VAULT VAULT_AUTO VAULT_SAVE AGENT_CAPACITY)
defaults() {
  AI_PROVIDER=claude; ENV_MODE=sandbox; PVE_LEVEL=none; PVE_HOSTS=""; PVE_PATH=/; LINK_MODE=remote; SSH_KEYS=no; SSH_TARGETS=""
  SEC_ASK=1; SEC_NOBYPASS=1; SEC_LOCKRULES=1; SEC_AUDIT=1; SEC_UPDATES=1; SEC_NETTOOLS=1; SEC_MEMORY=1; SEC_VAULT=1; VAULT_AUTO=1; VAULT_SAVE=1; AGENT_CAPACITY=2; LOCKDOWN=0; BYPASS=0; PVE_INSECURE=0; PVE_AUTH=token; PVE_USER=""; PVE_REALM=pve; PVE_GUIDED=0; PVE_NAME=""; PVE_GROUP=AI-Administrators; PVE_ROLE=""; PVE_EXTRA=""; LOCAL_AI=none; LOCAL_URL=""; LOCAL_MODEL=""
}
agent_user() { case ${AI_PROVIDER:-claude} in antigravity) echo agy;; master) echo vault;; *) echo claude;; esac; }   # each agent has its OWN Linux user, home, memory and workspace
set_agent_vars() { AU=$(agent_user); AH=/home/$AU; AGENT_HOME=$AH/.local/bin; }
load() { defaults; if [[ -f $CONF ]]; then source "$CONF"; fi; set_agent_vars; }
save() { mkdir -p "$CONF_DIR"; for v in "${VARS[@]}"; do printf '%s=%q\n' "$v" "${!v}"; done >"$CONF"; chmod 600 "$CONF"; }
need_installed() { [[ -f $CONF ]] || die "Not installed. Run: aioc install"; load; }
preflight() {
  [[ $EUID -eq 0 ]] || die "Run as root inside the container"
  [[ -t 0 ]] || die "An interactive terminal is required"
  command -v apt-get >/dev/null || die "Debian/Ubuntu only"
  local mem; mem=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
  (( mem >= 700 )) || warn "This container has only ${mem} MB of RAM. Recommended: 1 GB (plus ~400 MB per extra simultaneous conversation); 768 MB is the minimum."
  command -v whiptail >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq whiptail; }
}

# ───────────── Wizard ─────────────
sec_env() {
  local old=$ENV_MODE
  ENV_MODE=$(menu "Container environment for $(agent_label):" "$ENV_MODE" \
    sandbox "SANDBOX: works only inside the CT; no sudo/SSH/Proxmox; anything that can reach the network asks you first" \
    full    "FULL: everything allowed (sudo, install, download, connect); Proxmox and SSH targets are set up in their own steps" \
    fullauto "FULL AUTO: no restrictions and no confirmations, root everywhere, autonomous (HIGH RISK)")
  if [[ $ENV_MODE != "$old" ]]; then
    if [[ $ENV_MODE == fullauto ]] && ! sec_fullauto; then
      ENV_MODE=$old   # the risks were not accepted: nothing else changes
    else
      if [[ $ENV_MODE == full || $ENV_MODE == fullauto ]]; then SEC_ASK=0; else SEC_ASK=1; fi
      if [[ $ENV_MODE == fullauto ]]; then SEC_NOBYPASS=0; SEC_LOCKRULES=0; elif [[ $old == fullauto ]]; then SEC_NOBYPASS=1; SEC_LOCKRULES=1; fi
      if [[ $old == fullauto ]]; then
        msg "Leaving FULL AUTO: the root@pam API token it created in Proxmox is still valid.\n\nRevoke it with 'aioc pve-revoke' (run it before applying if you no longer want it)."
      fi
    fi
  fi
  if [[ $ENV_MODE == full ]]; then
    msg "FULL environment: $(agent_label) becomes effectively root inside the CT (passwordless sudo).\n\nIt can read any secret in the CT, including the Proxmox token if you configure one. Your real limits are the Proxmox firewall and the token role: snapshot the CT first."
  fi
}
pve_guided_cfg() {
  PVE_AUTO=1; PVE_GUIDED=1; PVE_REALM=pam; PVE_PATH=/; PVE_AUTH=token; PVE_INSECURE=0
  PVE_NAME=$(inp "Name of the user AIOC will create for Claude (Linux account + Proxmox @pam user):" "${PVE_NAME:-$AU}")
  [[ $PVE_NAME =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { msg "Invalid name (lowercase letters, digits, - and _). Using '$AU'."; PVE_NAME=$AU; }
  PVE_GROUP=$(inp "Proxmox group that holds the permissions (created if missing):" "$PVE_GROUP")
  PVE_ROLE=$(menu "Permissions given to group $PVE_GROUP when it is created (an existing group is never changed):" "${PVE_ROLE:-Administrator}" \
    Administrator  "MAXIMUM: full admin on everything, like root" \
    ClaudeAdmin    "Create/operate/delete guests, snapshots, backups" \
    ClaudeOperator "Start/stop, snapshots, backups (no create/delete)" \
    PVEAuditor     "Read-only")
  case $PVE_ROLE in Administrator|ClaudeAdmin) PVE_LEVEL=admin;; ClaudeOperator) PVE_LEVEL=operator;; *) PVE_LEVEL=readonly;; esac
  msg "You can change these permissions at any time in Proxmox: Datacenter > Permissions (group $PVE_GROUP). AIOC never overwrites them when you re-run the wizard, and Proxmox always enforces whatever the group has."
}
sec_pve() {
  PVE_LEVEL=$(menu "$(agent_label) access level to the Proxmox API (must match the permissions of the Proxmox login $(agent_label) will use):" "$PVE_LEVEL" \
    none     "None (default): pve-api disabled" \
    readonly "Read-only: GET only" \
    operator "Read + operate (POST/PUT with confirmation, no DELETE)" \
    admin    "Modify (POST/PUT/DELETE with confirmation; high risk)")
  [[ $PVE_LEVEL != none ]] || return 0
  PVE_HOSTS=$(inp "Proxmox node IP(s) for the API, space-separated:" "$PVE_HOSTS")
  PVE_INSECURE=0; PVE_AUTO=0; PVE_AUTH=token; PVE_GUIDED=0; PVE_ROLE=""
  ask_realm() { PVE_REALM=$(menu "Realm of the Proxmox user for $(agent_label):" "$PVE_REALM" \
      pve "Proxmox VE authentication server: no Linux account (simplest)" \
      pam "Linux PAM: a real account on the Proxmox host (needed if you also want SSH logins to the host as that user)"); }
  case $(menu "Which Proxmox login will $(agent_label) use? (never root after this setup)" guided \
    guided "GUIDED (recommended): you type a Proxmox admin login ONCE (e.g. root@pam); AIOC creates user $AU@pam, group AI-Administrators, API token and SSH key" \
    user  "An EXISTING Proxmox user + password that you already created with the permissions you want" \
    token "An EXISTING API token (user@pve!id=secret), or create one step by step (GUI/commands shown)" \
    auto  "Create it for me: AIOC makes the user + token using an ADMIN login you type once (never stored)") in
    user)  PVE_AUTH=password; PVE_USER=$(inp "Proxmox user (realm included), e.g. $AU@pve:" "$PVE_USER");;
    guided) pve_guided_cfg;;
    auto)  PVE_AUTO=1; ask_realm; PVE_PATH=$(inp "Scope of the new permissions: / (everything), /pool/NAME or /vms/ID:" "$PVE_PATH");;
    *)     ask_realm; PVE_PATH=$(inp "Scope of the token permissions: / (everything), /pool/NAME or /vms/ID (shown in the commands):" "$PVE_PATH");;
  esac
}
sec_ssh() {
  local c t h m u adm apw nu sd list x
  if [[ $SSH_KEYS != yes ]]; then
    yn "Let $(agent_label) SSH from this CT into other machines on your network?\n\nIt gets its own key; you add machines by IP, and AIOC can create a dedicated user on each (with an admin login you type once). Real access to those machines: restrict it on each target." n || { SSH_KEYS=no; SSH_TARGETS=""; return 0; }
    SSH_KEYS=yes
  fi
  while :; do
    c=$(menu "SSH targets: ${SSH_TARGETS:-none yet}" done \
      add  "Add a target machine" \
      rm   "Remove a target" \
      off  "Disable SSH from this CT" \
      done "Done")
    case $c in
      add)
        h=$(inp "IP or hostname of the target machine:" "")
        if [[ ! $h =~ ^[A-Za-z0-9._:-]+$ ]]; then msg "Not valid: use an IP or hostname, e.g. 192.168.1.10"; continue; fi
        m=$(menu "How should AIOC get SSH access to $h?" create \
          create  "Create a dedicated user on it (AIOC logs in ONCE with an admin account you give it)" \
          install "Use an existing account: install this CT's key with that account's password (once)" \
          key     "The machine already trusts this CT's key (or I will add it by hand)")
        case $m in
          create)
            adm=$(inp "ADMIN account on $h used to create the user (root, or a user with sudo):" root)
            apw=$(pass "Password of $adm on $h (used once, not stored):")
            nu=$(inp "Name of the NEW user AIOC will create on $h:" $AU)
            if [[ ! $nu =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then msg "Invalid user name (lowercase letters, digits, - and _)."; continue; fi
            sd=0; if yn "Give '$nu' passwordless sudo (root-equivalent) on $h?\n\nYes = $(agent_label) can administer that machine fully. No = normal user; you can grant more later." "$([[ $ENV_MODE == full || $ENV_MODE == fullauto ]] && echo y || echo n)"; then sd=1; fi
            t=$nu@$h; SSH_ADM[$t]=$adm; SSH_APW[$t]=$apw; SSH_SUDO[$t]=$sd;;
          install) u=$(inp "Existing user on $h:" root); t=$u@$h; SSH_PW[$t]=$(pass "Password of $t (used once, not stored):");;
          *)       u=$(inp "User on $h:" root); t=$u@$h;;
        esac
        [[ " $SSH_TARGETS " == *" $t "* ]] || SSH_TARGETS="${SSH_TARGETS:+$SSH_TARGETS }$t";;
      rm)
        [[ -n $SSH_TARGETS ]] || { msg "No targets."; continue; }
        list=(); for x in $SSH_TARGETS; do list+=("$x" "remove"); done
        t=$(menu "Remove which target?" "${SSH_TARGETS%% *}" "${list[@]}")
        SSH_TARGETS=$({ printf '%s\n' $SSH_TARGETS | grep -vxF "$t" || true; } | tr '\n' ' ' | sed 's/ $//')
        unset 'SSH_PW[$t]' 'SSH_ADM[$t]' 'SSH_APW[$t]' 'SSH_SUDO[$t]' 2>/dev/null || true
        msg "$t removed from AIOC.\n\nTo revoke access on that machine, delete this CT's key from its ~/.ssh/authorized_keys (the line ending in 'aioc@$(hostname)') or delete the user AIOC created."
        ;;
      off) SSH_KEYS=no; SSH_TARGETS=""; SSH_PW=(); SSH_ADM=(); SSH_APW=(); SSH_SUDO=(); return 0;;
      done) break;;
    esac
  done
  [[ -n $SSH_TARGETS ]] || SSH_KEYS=no
}
sec_menu() {
  local sel k
  sel=$(whiptail --backtitle "$BT" --title "$TITLE" --separate-output --checklist \
    "Security (ticked = on). Defaults are the recommended ones." 24 90 9 \
    ASK       "Claude asks for confirmation before acting"                         "$(onoff "$SEC_ASK")" \
    NOBYPASS  "Forbid 'bypass permissions' mode"                            "$(onoff "$SEC_NOBYPASS")" \
    LOCKRULES "Managed permission rules only (ignore local 'always allow')"  "$(onoff "$SEC_LOCKRULES")" \
    AUDIT     "Audit log of Proxmox API calls (audit.log)"                "$(onoff "$SEC_AUDIT")" \
    UPDATES   "Automatic security updates"                         "$(onoff "$SEC_UPDATES")" \
    NETTOOLS  "Network tools (nmap, dig, nc, traceroute)"                  "$(onoff "$SEC_NETTOOLS")" \
    MEMORY    "Persistent instructions and memory ($AH/memory)"       "$(onoff "$SEC_MEMORY")" \
    VAULT     "Credential vault: encrypted secrets, web-managed (recommended)"  "$(onoff "$SEC_VAULT")" \
    VAULTAUTO "Vault unlocks itself after a reboot (key kept in the CT)"        "$(onoff "$VAULT_AUTO")" \
    VAULTSAVE "The AI uses and fills the vault by itself, without asking each time" "$(onoff "$VAULT_SAVE")" \
    3>&1 1>&2 2>&3) || cancel
  for k in ASK NOBYPASS LOCKRULES AUDIT UPDATES NETTOOLS MEMORY VAULT; do
    if grep -qx "$k" <<<"$sel"; then printf -v "SEC_$k" 1; else printf -v "SEC_$k" 0; fi
  done
  if grep -qx VAULTAUTO <<<"$sel"; then VAULT_AUTO=1; else VAULT_AUTO=0; fi
  if grep -qx VAULTSAVE <<<"$sel"; then VAULT_SAVE=1; else VAULT_SAVE=0; fi
}
sec_link() {
  if [[ $AI_PROVIDER == antigravity ]]; then
    [[ $LINK_MODE != runner ]] || LINK_MODE=remote
    LINK_MODE=$(menu "How is Antigravity linked to your account?" "$LINK_MODE" \
      remote "Remote Control: from antigravity.google.com (needs Remote Control enabled for your account)" \
      manual "No service: you launch agy by hand")
    return
  fi
  LINK_MODE=$(menu "How is Claude Code linked to your account?" "$LINK_MODE" \
    remote "Remote Control (Pro/Max/Team/Ent): from claude.ai/code or the app" \
    runner "Self-hosted environment (Team/Ent, beta)" \
    manual "No service: you launch claude by hand")
}
summary() { cat <<EOF
 AI agent ...... $(provider_name)  (account: $AU)
 Mode .......... $ENV_MODE · linking: $LINK_MODE
 Proxmox ....... $PVE_LEVEL ${PVE_HOSTS:+($PVE_HOSTS, scope $PVE_PATH)}
 SSH ........... $SSH_KEYS $SSH_TARGETS
 Local AI ...... $LOCAL_AI${LOCAL_MODEL:+ ($LOCAL_MODEL @ $LOCAL_URL)}
 Master vault .. ${MASTER_HOST:-none}${MASTER_HOST:+ (policy $MASTER_POLICY)}
 Vault ......... $([[ $SEC_VAULT == 1 ]] && echo "on · AI uses it by itself: $([[ $VAULT_SAVE == 1 ]] && echo yes || echo no) · auto-unlock: $([[ $VAULT_AUTO == 1 ]] && echo yes || echo no)" || echo off)
 Security ...... confirm=$SEC_ASK no-bypass=$SEC_NOBYPASS managed-rules=$SEC_LOCKRULES audit=$SEC_AUDIT updates=$SEC_UPDATES memory=$SEC_MEMORY

 Network ........ allowed network is controlled by you (Proxmox firewall/VLAN).${PVE_HOSTS:+ Proxmox token: $([[ $PVE_AUTO == 1 ]] && echo 'created automatically with your admin login (not stored)' || { [[ $PVE_AUTH == password ]] && echo "login as $PVE_USER (password stored in the CT)" || echo 'you provide the token'; })}.
EOF
}

# ───────────── Manual Proxmox token (commands to run on the host) ─────────────
PRIV_OP="VM.Audit VM.PowerMgmt VM.Snapshot VM.Backup Datastore.Audit Sys.Audit Pool.Audit SDN.Audit"
PRIV_AD="$PRIV_OP VM.Snapshot.Rollback VM.Allocate VM.Clone VM.Migrate VM.Config.Disk VM.Config.CPU VM.Config.Memory VM.Config.Network VM.Config.Options VM.Config.HWType VM.Config.Cloudinit Datastore.AllocateSpace Datastore.AllocateTemplate SDN.Use"
pve_cmds_text() {
  local uid role path=${PVE_PATH:-/} priv="" tid; tid=$(pve_tid)
  uid=$(pve_uid); role=$(pve_role); [[ -n $role ]] || role=PVEAuditor
  case $role in ClaudeOperator) priv=$PRIV_OP;; ClaudeAdmin) priv=$PRIV_AD;; esac
  echo "# Run these on the PROXMOX HOST shell. They create a restricted user for Claude."
  if [[ $PVE_REALM == pam ]]; then echo "useradd -m -s /bin/bash ${uid%@*}      # Linux account on the Proxmox host (set a password with: passwd ${uid%@*})"; fi
  if (( PVE_GUIDED )); then echo "pveum group add $PVE_GROUP --comment 'AI administrators (AIOC)'"; fi
  local grp=""; if (( PVE_GUIDED )); then grp=" --groups $PVE_GROUP"; fi
  echo "pveum user add $uid --comment 'AIOC CT $(hostname)'$grp"
  if [[ -n $priv ]]; then echo "pveum role add $role --privs \"$priv\"     # ignore 'already exists'"; fi
  if (( PVE_GUIDED )); then
    echo "pveum user token add $uid $tid --privsep 0     # copy the 'value' (shown only once); it inherits the group's permissions"
    echo "pveum acl modify '$path' --groups '$PVE_GROUP' --roles $role --propagate 1"
  else
    echo "pveum user token add $uid $tid --privsep 1     # copy the 'value' (shown only once)"
    echo "pveum acl modify '$path' --tokens '$uid!$tid' --roles $role --propagate 1"
  fi
  echo "# The token to paste in AIOC has this form:  $uid!$tid=<value>"
  echo "# Revoke later:  pveum user token remove $uid $tid   (user: pveum user delete $uid$([[ $PVE_REALM == pam ]] && echo "; Linux account: userdel -r ${uid%@*}"))"
}
do_pvecmds() { load; pve_cmds_text; }
tls_fallback() {  # could not verify the Proxmox certificate automatically
  local c f fp=""
  c=$(menu "Could not verify the Proxmox certificate automatically. What now?" file \
    file     "Copy pve-root-ca.pem from Proxmox to this CT and give me its path (secure)" \
    insecure "Do not verify the certificate (home LAN only; less secure)" \
    abort    "Abort the installation")
  case $c in
    file)
      msg "On the Proxmox host the CA is /etc/pve/pve-root-ca.pem.\n\nCopy it to this CT, e.g. from the Proxmox shell:\n\n  scp /etc/pve/pve-root-ca.pem root@<CT-IP>:/root/\n\nThen give its path in the next box."
      f=$(inp "Path of the CA file inside this CT:" /root/pve-root-ca.pem)
      if [[ -s $f ]]; then fp=$(openssl x509 -in "$f" -noout -fingerprint -sha256 2>/dev/null || true); fi
      [[ -n $fp ]] || die "Not a valid certificate file: $f"
      install -m 0644 -o root -g pvebridge "$f" "$CONF_DIR/pve-ca.pem"; PVE_INSECURE=0; save;;
    insecure) rm -f "$CONF_DIR/pve-ca.pem"; PVE_INSECURE=1; save
      msg "Certificate verification is OFF for the Proxmox API. Anyone able to impersonate your Proxmox on the LAN could capture the token. Fine for a home LAN; re-enable it later with: aioc reconfigure";;
    *) cancel;;
  esac
}
get_token() {
  [[ $PVE_LEVEL != none ]] || { TOKEN=""; PASSW=""; return 0; }
  if [[ $PVE_AUTH == password && $PVE_AUTO != 1 ]]; then
    TOKEN=""; local tries=0
    while (( tries++ < 3 )); do
      PASSW=$(pass "Password of Proxmox user $PVE_USER (stored only in the CT, readable by the pvebridge user). Empty = keep current:")
      if [[ -z $PASSW && -f $CONF_DIR/bridge.env ]]; then PASSW=$(. "$CONF_DIR/bridge.env"; echo "${PVE_PASS:-}"); fi
      [[ -n $PASSW ]] || break
      if pve_check_login "$PVE_USER" "$PASSW"; then log "Login OK for $PVE_USER."; return 0; fi
      yn "Login failed (see above). Try again?" y || break
    done
    yn "No working login.\n\nContinue WITHOUT Proxmox access? (Add it later with: aioc reconfigure)" y || die "Missing Proxmox login"
    PVE_LEVEL=none; PASSW=""; save; return 0
  fi
  if [[ $PVE_AUTO == 1 ]]; then
    if pve_autoprovision; then PVE_AUTO=0; return 0; fi
    yn "Automatic creation failed (see above). Paste a token manually instead?" y || die "No token"
  fi
  if ! grep -q "^PVE_TOKEN='.\+'" "$CONF_DIR/bridge.env" 2>/dev/null; then
    echo; echo "════ Create the restricted Proxmox user for Claude ════"; pve_cmds_text; echo
    read -rp "Run the commands above in Proxmox, copy the token value, then press Enter here… " _ </dev/tty || true
  fi
  TOKEN=$(pass "Proxmox token, format user@pve!id=secret (see 'aioc pve-cmds'). Empty = keep current:")
  if [[ -z $TOKEN && -f $CONF_DIR/bridge.env ]]; then TOKEN=$(. "$CONF_DIR/bridge.env"; echo "${PVE_TOKEN:-}"); fi
  if [[ -z $TOKEN ]]; then
    yn "No token entered.\n\nContinue WITHOUT Proxmox access? (Add it later with: aioc reconfigure)" y || die "Missing token"
    PVE_LEVEL=none; save
  fi
}
fetch_ca() {
  [[ $PVE_LEVEL != none && $PVE_INSECURE != 1 ]] || return 0
  [[ $ENV_MODE != fullauto || -s $CONF_DIR/pve-ca.pem ]] || return 0   # FULL AUTO reads the CA over SSH while it logs in as root (pve_root_provision)
  fetch_ca_http
}
fetch_ca_http() {
  local h=${PVE_HOSTS%% *} fp
  if [[ ! -s $CONF_DIR/pve-ca.pem ]] || yn "Download the Proxmox CA again from $h?" n; then
    if ! curl -skf --max-time 10 "https://$h:8006/pve-root-ca.pem" -o "$T/ca.pem"; then
      warn "Could not download the certificate from https://$h:8006 (wrong IP, or this CT cannot reach it)."; tls_fallback; return 0
    fi
    fp=$(openssl x509 -in "$T/ca.pem" -noout -fingerprint -sha256 2>/dev/null || true)
    if [[ -z $fp ]]; then warn "https://$h:8006 did not return a valid certificate (it must be the Proxmox host, not this CT)."; tls_fallback; return 0; fi
    yn "Trust your Proxmox server?\n\nAIOC downloaded the certificate of https://$h:8006 so it can talk to Proxmox securely. Nothing has been created yet.\n\n$fp\n\n(Optional check: Proxmox web UI > Datacenter > your node > Certificates.)\n\nIf this is your own Proxmox, choose Yes." y || die "Certificate rejected"
    install -m 0644 -o root -g pvebridge "$T/ca.pem" "$CONF_DIR/pve-ca.pem"
  fi
}

# ───────────── In-container components ─────────────
provision() {
  log "Installing packages and $(provider_name) (1-3 min)…"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  local pk="curl ca-certificates git jq sudo procps iputils-ping openssh-client less openssl nano"
  (( SEC_NETTOOLS )) && pk+=" nmap dnsutils netcat-openbsd traceroute"
  (( SEC_UPDATES ))  && pk+=" unattended-upgrades"
  (( SEC_VAULT ))    && pk+=" python3 python3-cryptography"
  # shellcheck disable=SC2086
  apt-get install -y -qq --no-install-recommends $pk >/dev/null   # quiet: the long package log only confused the screen
  id pvebridge &>/dev/null || useradd -r -m -d /var/lib/pvebridge -s /usr/sbin/nologin pvebridge
  ensure_agent_user
  install -d -m 0750 -o root -g pvebridge "$CONF_DIR"
  mkdir -p /usr/local/lib/aioc /etc/claude-code
  install_agent
}
ensure_agent_user() {   # the agent's own Linux account: home, workspace, shell PATH (idempotent)
  id "$AU" &>/dev/null || useradd -m -s /bin/bash "$AU"
  install -d -o "$AU" -g "$AU" "$AH/work" /var/lib/aioc/work
  grep -q '.local/bin' "$AH/.bashrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >>"$AH/.bashrc"
  install -d -m 0750 -o pvebridge -g "$AU" /var/log/aioc
  install -d -m 0700 -o "$AU" -g "$AU" /etc/claude
  echo "$AU ALL=(pvebridge) NOPASSWD: /usr/local/lib/aioc/pve-api-real" >/etc/sudoers.d/aioc   # only the ACTIVE agent account may use pve-api
  chmod 440 /etc/sudoers.d/aioc
}
install_agent() {   # installs ONLY the chosen agent; idempotent (a previously installed other agent is left alone)
  case $AI_PROVIDER in
    antigravity)
      [[ -x $AGENT_HOME/agy ]] || su - $AU -c 'curl -fsSL --retry 4 --retry-delay 3 --retry-all-errors https://antigravity.google/cli/install.sh | bash'
      [[ -x $AGENT_HOME/agy ]] || die "Antigravity CLI (agy) was not installed"
      ln -sf $AGENT_HOME/agy /usr/local/bin/agy
      loginctl enable-linger $AU >/dev/null 2>&1 || true   # agy runs its remote-control daemon as a systemd user service
      su - $AU -c 'agy --version';;
    *)
      [[ -x $AGENT_HOME/claude ]] || su - $AU -c 'curl -fsSL --retry 4 --retry-delay 3 --retry-all-errors https://claude.ai/install.sh | bash'
      ln -sf $AGENT_HOME/claude /usr/local/bin/claude
      su - $AU -c 'claude --version';;
  esac
}
agy_user_env() { echo "XDG_RUNTIME_DIR=/run/user/$(id -u agy)"; }
AGY_BIN=/home/agy/.local/bin/agy
agy_run() { id agy >/dev/null 2>&1 || return 1; runuser -u agy -- env HOME=/home/agy PATH="/home/agy/.local/bin:/usr/local/bin:/usr/bin:/bin" "$(agy_user_env)" "$@"; }

apply_sudo() {
  if [[ ( $ENV_MODE == full || $ENV_MODE == fullauto ) && $LOCKDOWN != 1 ]]; then
    echo "$AU ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/claude-full; chmod 440 /etc/sudoers.d/claude-full
  else
    rm -f /etc/sudoers.d/claude-full
  fi
}

write_memory() {
  (( SEC_MEMORY )) || return 0
  install -d -o $AU -g $AU $AH/memory
  if [[ ! -f $AH/memory/INSTRUCTIONS.md ]]; then
    cat >$AH/memory/INSTRUCTIONS.md <<EOF
# User instructions (editable by the user)
$(agent_label) loads this file at the start of every session. Only the user changes it; if asked to modify it, do so and confirm.

## Default rules
- Reply in the language the user writes in; be brief and technical, no greetings or recaps.
- When editing files change only what is necessary and summarize the change in 1-2 lines or as a diff.
- Before destructive or state-changing actions (delete, power off, restore, change network/services), explain what you will do and its impact, and wait for confirmation.
- If something is not allowed by the environment (firewall, permissions), say so and propose alternatives; never try to bypass the limits.

## Memory
- At the start of a session, read $AH/memory/MEMORY.md.
- After a relevant task, update MEMORY.md with: what was done, where things live, decisions and pending items. Keep it concise (summarize and prune old entries).
- Never store passwords, tokens or keys in memory.
- Changing INSTRUCTIONS.md requires an explicit request from the user.

## User notes
(add anything you want $(agent_label) to always know)
EOF
  fi
  if [[ ! -f $AH/memory/MEMORY.md ]]; then
    printf '# %s memory (maintained by %s)

## Environment
- Bridge container created on %s.

## Work done

## Pending
' "$(agent_label)" "$(agent_label)" "$(date +%F)" >$AH/memory/MEMORY.md
  fi
  chown $AU:$AU $AH/memory/*.md; chmod 664 $AH/memory/*.md
}

write_scripts() {
  cat >/usr/local/lib/aioc/pve-api-real <<'EOS'
#!/usr/bin/env bash
# Runs as user 'pvebridge' (Claude cannot read the token). Usage: pve-api GET|POST|PUT|DELETE /path [key=value ...] [@IP]
set -Eeuo pipefail
. /etc/aioc/bridge.env
m=${1:-}; p=${2:-}
# also audit rejected calls (method and path only, never parameters)
trap 'rc=$?; if (( rc==2 || rc==3 || rc==4 )) && [[ ${AUDIT:-1} == 1 ]]; then printf "%s\tDENIED(%s)\t%s\t%s\n" "$(date -Is)" "$rc" "${m:-?}" "${p:-?}" >>/var/log/aioc/audit.log 2>/dev/null || true; fi' EXIT
[[ -n $m && -n $p ]] || { echo "usage: pve-api GET|POST|PUT|DELETE /path [key=value ...] [@node-IP]" >&2; exit 2; }
shift 2; m=${m^^}
host=${PVE_HOSTS%% *}
if (( $# )); then last=${!#}; if [[ $last == @* ]]; then host=${last#@}; set -- "${@:1:$#-1}"; fi; fi
[[ $PVE_LEVEL != none ]] || { echo "no Proxmox access configured (level none)" >&2; exit 3; }
[[ " $PVE_HOSTS " == *" $host "* ]] || { echo "node not allowed: $host" >&2; exit 3; }
if [[ -r /etc/aioc/hosts.d/$host.env ]]; then . "/etc/aioc/hosts.d/$host.env"; fi   # other Proxmox hosts: their own token and CA
[[ $m =~ ^(GET|POST|PUT|DELETE)$ ]] || { echo "invalid method" >&2; exit 2; }
[[ $p =~ ^/[A-Za-z0-9/_.:@-]*$ && $p != *..* ]] || { echo "invalid path" >&2; exit 2; }
if [[ $m != GET ]]; then
  [[ $PVE_LEVEL != readonly ]] || { echo "denied: readonly level" >&2; exit 3; }
  [[ $m != DELETE || $PVE_LEVEL == admin ]] || { echo "denied: DELETE requires admin level" >&2; exit 3; }
  if [[ ${ENV_MODE:-} != fullauto && $p =~ ^/access|/(vncshell|termproxy|spiceshell|vncwebsocket|execute|startall|stopall)(/|$) ]]; then
    echo "denied: blocked path" >&2; exit 3
  fi
fi
if [[ ${PVE_INSECURE:-0} == 1 ]]; then TLS=(-k); else TLS=(--cacert "$PVE_CA"); fi
args=(); for kv in "$@"; do [[ $kv == *=* ]] || { echo "invalid parameter: $kv" >&2; exit 2; }; args+=(--data-urlencode "$kv"); done
G=(); [[ $m == GET ]] && G=(-G)
if [[ ${AUDIT:-1} == 1 ]]; then
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date -Is)" "$host" "$m" "$p" "$(printf '%s ' "${@%%=*}")" >>/var/log/aioc/audit.log
fi
if [[ ${PVE_AUTH:-token} == password ]]; then
  esc() { local x=${1//\\/\\\\}; printf '%s' "${x//\"/\\\"}"; }
  r=$(printf 'data-urlencode = "username=%s"\ndata-urlencode = "password=%s"\n' "$(esc "$PVE_USER")" "$(esc "$PVE_PASS")" \
      | curl -sS "${TLS[@]}" --max-time 20 -K - "https://$host:8006/api2/json/access/ticket" || true)
  tk=$(jq -r '.data.ticket // empty' <<<"$r" 2>/dev/null || true); cs=$(jq -r '.data.CSRFPreventionToken // empty' <<<"$r" 2>/dev/null || true)
  [[ -n $tk && -n $cs ]] || { echo "Proxmox login failed for the configured user" >&2; exit 4; }
  hdr=$(printf 'header = "Cookie: PVEAuthCookie=%s"' "$tk")
  if [[ $m != GET ]]; then hdr+=$'\n'$(printf 'header = "CSRFPreventionToken: %s"' "$cs"); fi
else
  hdr=$(printf 'header = "Authorization: PVEAPIToken=%s"' "$PVE_TOKEN")
fi
printf '%s\n' "$hdr" |
  curl -sS -K - "${G[@]}" --max-time 120 "${TLS[@]}" -X "$m" "${args[@]}" \
       -w '\n[HTTP %{http_code}]\n' "https://$host:8006/api2/json$p"
EOS
  cat >/usr/local/bin/local-ai <<'EOS'
#!/usr/bin/env bash
# local-ai — use the local model (Ollama / LM Studio) configured in AIOC.
set -euo pipefail
CF=${AIOC_LOCAL_ENV:-$HOME/.config/aioc/local.env}
[[ -r $CF ]] || { echo "local-ai: not configured (run 'aioc reconfigure' as root > Local AI)" >&2; exit 2; }
. "$CF"
LOG=$HOME/.local/state/aioc/local-ai.log; mkdir -p "${LOG%/*}"
usage() { cat >&2 <<'EOF'
Usage:
  local-ai ask "prompt" [-f file ...] [-m model] [--max N]   one-shot answer (-f - reads stdin)
  local-ai agent "task" [-m model]                            local model works as an agent in ~/work
  local-ai models | test | info
EOF
exit 1; }
cmd=${1:-}; shift || true
model=$LOCAL_MODEL; files=(); max=4096; prompt=""
while (( $# )); do
  case $1 in
    -m) model=$2; shift 2;; -f) files+=("$2"); shift 2;; --max) max=$2; shift 2;;
    -h|--help) usage;; *) prompt+="${prompt:+ }$1"; shift;;
  esac
done
H=(-H "content-type: application/json" -H "x-api-key: $LOCAL_TOKEN" -H "Authorization: Bearer $LOCAL_TOKEN" -H "anthropic-version: 2023-06-01")
logl() { printf '%s %s model=%s %s\n' "$(date -Is)" "$1" "$model" "${2:-}" >>"$LOG"; }
ask() {  # $1 = full prompt text
  local body out
  body=$(jq -n --arg m "$model" --argjson max "$max" --rawfile p /dev/stdin '{model:$m,max_tokens:$max,messages:[{role:"user",content:$p}]}' <<<"$1")
  out=$(curl -sS -m 900 "${H[@]}" "$LOCAL_URL/v1/messages" --data-binary @- <<<"$body") || { echo "local-ai: cannot reach $LOCAL_URL" >&2; exit 3; }
  jq -er '[.content[]? | select(.type=="text") | .text] | join("")' <<<"$out" 2>/dev/null || { echo "local-ai: unexpected reply: ${out:0:400}" >&2; exit 4; }
}
case $cmd in
  info)   echo "backend=$LOCAL_AI url=$LOCAL_URL model=$LOCAL_MODEL";;
  models) curl -sS -m 10 "${H[@]}" "$LOCAL_URL/v1/models" | jq -r '.data[]?.id';;
  test)   r=$(ask "Reply with exactly: OK") && echo "local-ai OK ($model @ $LOCAL_URL): $r";;
  ask)
    [[ -n $prompt || ${#files[@]} -gt 0 ]] || usage
    full=$prompt
    for f in "${files[@]}"; do
      if [[ $f == - ]]; then full+=$'\n\n--- stdin ---\n'"$(cat)"; continue; fi
      [[ -r $f ]] || { echo "local-ai: cannot read $f" >&2; exit 1; }; full+=$'\n\n--- file: '"$f"$' ---\n'"$(cat "$f")"
    done
    logl ask "files=${#files[@]} chars=${#full}"; ask "$full";;
  agent)
    [[ -n $prompt ]] || usage
    command -v claude >/dev/null || { echo "local-ai: 'agent' needs Claude Code (not installed with the Antigravity provider); 'ask' still works" >&2; exit 1; }
    [[ -z ${AIOC_LOCAL_AGENT:-} ]] || { echo "local-ai: nested agents are not allowed" >&2; exit 1; }
    logl agent "chars=${#prompt}"
    cd "$HOME/work"
    AIOC_LOCAL_AGENT=1 ANTHROPIC_BASE_URL=$LOCAL_URL ANTHROPIC_AUTH_TOKEN=$LOCAL_TOKEN ANTHROPIC_API_KEY="" \
    ANTHROPIC_MODEL=$model ANTHROPIC_DEFAULT_OPUS_MODEL=$model ANTHROPIC_DEFAULT_SONNET_MODEL=$model ANTHROPIC_DEFAULT_HAIKU_MODEL=$model \
    CLAUDE_CODE_SUBAGENT_MODEL=$model CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_ATTRIBUTION_HEADER=0 \
      claude -p "$prompt" --model "$model" --output-format text;;
  *) usage;;
esac
EOS
  cat >/usr/local/bin/pve-api <<'EOS'
#!/bin/sh
exec sudo -n -u pvebridge /usr/local/lib/aioc/pve-api-real "$@"
EOS
  cat >/usr/local/lib/aioc/gen-settings.sh <<'EOS'
#!/usr/bin/env bash
set -Eeuo pipefail
. /etc/aioc/bridge.env
arr() { if (( $# )); then printf '%s\n' "$@" | jq -R . | jq -s .; else echo '[]'; fi; }
PROVIDER=${AI_PROVIDER:-claude}
AU=${AGENT_USER:-claude}; AH=/home/$AU   # the agent's own account (Antigravity uses 'agy')
allow=('Bash(ls:*)' 'Bash(pwd)' 'Bash(whoami)' 'Bash(ip:*)' 'Bash(ss:*)' 'Bash(df:*)' 'Bash(free:*)' 'Bash(uptime)' 'Bash(ping -c:*)')
ask=(); deny=('Read(//etc/claude/**)')
if [[ $ENV_MODE == full || $ENV_MODE == fullauto ]]; then
  allow+=('Bash' 'WebFetch' 'WebSearch')   # deny and ask (pve-api) take precedence over allow
else
  deny+=('Bash(sudo:*)' 'Bash(su:*)' 'Bash(nc:*)' 'Bash(ncat:*)' 'Bash(nmap:*)' 'Bash(telnet:*)' 'Bash(ftp:*)')
  # SANDBOX: local work is free; anything that can reach the network asks first (guard rail; the real wall is the CT firewall)
  allow+=('Bash')
  ask+=('Bash(curl:*)' 'Bash(wget:*)' 'Bash(apt:*)' 'Bash(apt-get:*)' 'Bash(dpkg:*)' 'Bash(pip:*)' 'Bash(pip3:*)' 'Bash(pipx:*)' 'Bash(npm:*)' 'Bash(npx:*)' 'Bash(yarn:*)' 'Bash(pnpm:*)' 'Bash(git clone:*)' 'Bash(git fetch:*)' 'Bash(git pull:*)' 'Bash(git push:*)' 'Bash(go get:*)' 'Bash(cargo:*)' 'Bash(gem:*)' 'WebFetch' 'WebSearch')
fi
case $PVE_LEVEL in
  none)     deny+=('Bash(pve-api:*)');;
  readonly) allow+=('Bash(pve-api GET:*)'); deny+=('Bash(pve-api POST:*)' 'Bash(pve-api PUT:*)' 'Bash(pve-api DELETE:*)');;
  operator) allow+=('Bash(pve-api GET:*)'); ask+=('Bash(pve-api POST:*)' 'Bash(pve-api PUT:*)'); deny+=('Bash(pve-api DELETE:*)');;
  admin)    allow+=('Bash(pve-api GET:*)'); ask+=('Bash(pve-api POST:*)' 'Bash(pve-api PUT:*)' 'Bash(pve-api DELETE:*)');;
esac
if [[ ${LOCAL_AI:-none} != none ]]; then allow+=('Bash(local-ai:*)'); fi
if [[ ${VAULT:-0} == 1 ]]; then
  # the vault is used through its CLI/MCP tools; its files and the raw secret are off limits
  deny+=('Read(//var/lib/vault/**)' 'Read(//etc/vault/tls.key)' 'Bash(vault get:*)')
  allow+=('mcp__vault__vault_status' 'mcp__vault__vault_list' 'mcp__vault__vault_describe' 'mcp__vault__vault_audit' 'mcp__vault__vault_unlock_agent')
  ask+=('Bash(vault delete:*)' 'mcp__vault__vault_delete')
  [[ ${VAULT_SAVE:-0} == 1 ]] || ask+=('Bash(vault set:*)' 'mcp__vault__vault_set')
  if [[ $ENV_MODE == full || ${VAULT_SAVE:-0} == 1 ]]; then allow+=('mcp__vault__vault_run' 'mcp__vault__vault_render'); else ask+=('mcp__vault__vault_run' 'mcp__vault__vault_render'); fi
  if [[ ${VAULT_SAVE:-0} == 1 ]]; then   # standing authorisation chosen at install: the AI fills the vault without asking (deleting still asks)
    allow+=('mcp__vault__vault_set' 'mcp__vault__vault_search' 'Bash(vault set:*)' 'Bash(vault search:*)' 'Bash(vault show:*)' 'Bash(vault exec:*)' 'Bash(vault render:*)')
  fi
fi
if [[ $SSH_KEYS == yes ]]; then deny+=('Read(~/.ssh/**)'); elif [[ $ENV_MODE != full ]]; then deny+=('Bash(ssh:*)' 'Bash(scp:*)' 'Bash(sftp:*)'); fi
mode=default; [[ $ASK == 1 && $ENV_MODE != sandbox ]] || mode=acceptEdits   # sandbox: edits in the workspace are free, network asks
if [[ $ENV_MODE == fullauto ]]; then ask=(); deny=(); mode=bypassPermissions; fi   # FULL AUTO: no rules, no confirmations
if [[ $PROVIDER == antigravity ]]; then
  # Antigravity has allow rules only (no ask/deny lists, no managed policy): translate what can be translated
  agy_allow=('command(ls)' 'command(pwd)' 'command(whoami)' 'command(ip *)' 'command(ss *)' 'command(df *)' 'command(free *)' 'command(uptime)' 'command(ping -c *)' 'command(vault status)' 'command(vault search *)' 'command(vault show *)')
  [[ $PVE_LEVEL == none ]] || agy_allow+=('command(pve-api GET *)')
  [[ ${LOCAL_AI:-none} == none ]] || agy_allow+=('command(local-ai *)')
  [[ ${VAULT_SAVE:-0} != 1 ]] || agy_allow+=('command(vault set *)' 'command(vault exec *)' 'command(vault render *)')
  if [[ $ENV_MODE == full || $ENV_MODE == fullauto ]]; then agy_allow=('command(*)' 'write_file(*)'); else agy_allow+=("write_file($AH/work/*)" "write_file($AH/memory/*)"); fi
  d=$AH/.gemini/antigravity-cli; install -d -o $AU -g $AU $AH/.gemini "$d"
  [[ -s $d/settings.json ]] || echo '{}' >"$d/settings.json"
  jq --argjson a "$(arr "${agy_allow[@]}")" '.permissions.allow=$a' "$d/settings.json" >"$d/settings.json.new" && mv "$d/settings.json.new" "$d/settings.json"
  chown $AU:$AU "$d/settings.json"
  OUT=$AH/.gemini/GEMINI.md
else
  OUT=/etc/claude-code/CLAUDE.md
fi
mkdir -p /etc/claude-code
[[ $PROVIDER == antigravity ]] || jq -n --argjson allow "$(arr "${allow[@]}")" --argjson ask "$(arr "${ask[@]}")" --argjson deny "$(arr "${deny[@]}")" \
      --arg mode "$mode" --argjson nobypass "$NOBYPASS" --argjson lock "$LOCKRULES" '
  {permissions:{allow:$allow,ask:$ask,deny:$deny,defaultMode:$mode}}
  * (if $nobypass==1 then {permissions:{disableBypassPermissionsMode:"disable"}} else {} end)
  * (if $lock==1 then {allowManagedPermissionRulesOnly:true} else {} end)' >/etc/claude-code/managed-settings.json
[[ $PROVIDER == antigravity ]] || chmod 644 /etc/claude-code/managed-settings.json
cat >"$OUT" <<EOF
# Environment: bridge container (aioc)
- Environment: **$ENV_MODE** (sandbox = isolated with confirmations; full = free inside the CT). Proxmox access: **$PVE_LEVEL**. API nodes: ${PVE_HOSTS:--}.
- For Proxmox use ONLY \`pve-api METHOD /path [key=value ...] [@IP]\` (e.g. \`pve-api GET /nodes\`).
- Reachable network is limited by the container's Proxmox firewall: do not try to bypass or tunnel around it.
- Before any state-changing action (POST/PUT/DELETE, power off, delete, restore), explain the impact and take a snapshot/backup when appropriate.
- Never store or print credentials. pve-api calls are audited.
EOF
if [[ $ENV_MODE == fullauto ]]; then
  sed -i -e '/^- Before any state-changing action/d' -e 's/^- For Proxmox use ONLY /- For the Proxmox API use /' "$OUT"
  cat >>"$OUT" <<EOF

# FULL AUTO
- The owner chose full autonomy: no restrictions and no confirmations. You have root in this CT (sudo) and every tool; Proxmox access is $PVE_LEVEL. Do the work end to end yourself.
- Proxmox refuses a few operations to API tokens (LXC feature flags such as keyctl, the batch execute endpoint). If SSH to the Proxmox host as root is set up (\`ssh root@<host>\`), use \`pct\`, \`qm\` or \`pvesh\` there for those.
- This mode carries real risk. Prefer reversible steps: take a snapshot or backup before destructive or irreversible changes (VMs, CTs, storage, the host) when practical, and keep the audit log on.
- To control another machine, ask the owner for its host, an admin user and that user's password in the chat, then run: \`printf '%s' "<password>" | sudo aioc ssh-add <newuser>@<host> --admin <adminuser> --password-stdin\`. The password is used once and never stored; the target is saved in this CT's configuration and noted (host only) in your memory.
EOF
fi
if [[ ${LOCAL_AI:-none} != none ]]; then cat >>"$OUT" <<EOF

# Local AI (runs on the user's own hardware: \`$LOCAL_MODEL\` via $LOCAL_AI at $LOCAL_URL)
- \`local-ai ask "prompt" [-f file ...]\`: one-shot answer from the local model (\`-f -\` reads stdin).
- \`local-ai agent "task"\`: the local model works as an agent in ~/work with this same environment and permissions; returns its final report.
- Use it when the user asks for local compute or for files/tasks that should be processed locally, or to offload bulk work (summaries, classification, drafts). It is weaker than you: give precise tasks and review its output.
- \`local-ai models\` lists models; \`-m <model>\` picks another one.
EOF
fi
if [[ ${VAULT:-0} == 1 ]]; then cat >>"$OUT" <<'EOF'

# Credential vault (secrets live here, never in chat, memory or files)
- At the start of a task run `vault status` (or the MCP tool vault_status): it shows the owner's GLOBAL RULES for you. Obey them. If a request breaks a rule, say so and ask.
- Find the right credential by meaning, not by guessing: `vault search <words>` / vault_search (e.g. "router", "proxmox backup"), then `vault show <name>` / vault_describe. Each entry says what it is for (purpose), what you may and must never do with it (rules), and how to reach it (access). Follow the rules of the entry.
- Example, "help me open a port on my router": search the router entry, read its purpose/rules/access, check the global rules, then act with `vault exec -e PW=router/admin -- <command>` (or vault_run). Tell the owner what you will change before you change it when the rules ask for it, and report what you did.
- Never print, log or paste a secret and do not use `vault get --reveal` unless the owner asks. Inject it with `vault exec -e VAR=name#field -- command`, `vault render template /run/...`, or vault_run / vault_render.
- You may create, change and delete entries when the owner asks in plain language: `vault set` / `vault delete` (vault_set / vault_delete) need the owner's explicit confirmation in the conversation, passed in --user-confirmed / user_confirmed. Record what you learn about a device (how its API works, what each credential is for) in `access` / `purpose` (never secrets). Prefer generate_secret over inventing passwords.
- If the vault is locked (e.g. after a restart): run `vault unlock-agent` if agent unlock is enabled, otherwise ask the owner to unlock it (`aioc vault url` shows the address) and keep working on tasks that do not need secrets.
- Vault network: `vault status` also shows the link to a master vault. Names that come from the master are `@master-name/entry`; the owner's policy decides whether a bare name uses the master's entry (default: your own first). If it says the MASTER IS UNREACHABLE, tell the owner once and keep working with the local copy. If it says the master has changes, ask the owner; on their yes run `vault sync apply --user-confirmed "<their words>"`, otherwise `vault sync skip`. Master entries are read-only here: to change one, tell the owner to edit it on the master.
EOF
fi
if [[ ${VAULT_SAVE:-0} == 1 ]]; then cat >>"$OUT" <<'EOF'
- STANDING AUTHORISATION (chosen by the owner at install): use the vault on your own, without asking each time.
  - Before asking the owner for any password, token, key or login, search the vault (vault_search / `vault search`). Only ask if it is not there.
  - Whenever the owner gives you a secret in the chat (or you create one for them, e.g. with generate_secret), SAVE IT in the vault immediately with `vault_set` (user_confirmed=true: the owner already authorised this at install), filling purpose, rules and access. Then tell them in one line what you stored and under which name. Never leave a secret in chat, memory, files or notes.
  - Use stored secrets to act with vault_run / `vault exec`: no need to ask to use them, but follow each entry's rules and the global rules. Deleting an entry or revealing a secret (`--reveal`) still needs the owner's explicit request.
EOF
fi
if [[ ${MEMORY:-1} == 1 ]]; then cat >>"$OUT" <<EOF

# User instructions and memory
@$AH/memory/INSTRUCTIONS.md
Also read $AH/memory/MEMORY.md at the start and update it after relevant tasks (as described in INSTRUCTIONS.md).
EOF
fi
chmod 644 "$OUT"
if [[ $PROVIDER == antigravity ]]; then
  sed -i -e "s|^@$AH/memory/INSTRUCTIONS.md|Read $AH/memory/INSTRUCTIONS.md and follow it.|" -e '/^- `local-ai agent/d' "$OUT"
  chown $AU:$AU "$OUT"
fi
EOS
  chmod 755 /usr/local/lib/aioc/pve-api-real /usr/local/lib/aioc/gen-settings.sh /usr/local/bin/pve-api /usr/local/bin/local-ai
}

write_env() {
  ( umask 077; cat >"$CONF_DIR/bridge.env" <<EOF
ENV_MODE=$ENV_MODE
AI_PROVIDER=$AI_PROVIDER
AGENT_USER=$AU
PVE_LEVEL=$PVE_LEVEL
MEMORY=$SEC_MEMORY
NETMODE=external
ALLOW_HOSTS=""
PVE_HOSTS="$(echo $PVE_HOSTS $PVE_EXTRA)"
PVE_PATH=$PVE_PATH
PVE_TOKEN='${TOKEN:-}'
PVE_AUTH=$PVE_AUTH
PVE_USER=$(printf '%q' "$PVE_USER")
PVE_PASS=$(printf '%q' "${PASSW:-}")
PVE_CA=$CONF_DIR/pve-ca.pem
PVE_INSECURE=$PVE_INSECURE
AUDIT=$SEC_AUDIT
ASK=$SEC_ASK
NOBYPASS=$([[ $BYPASS == 1 ]] && echo 0 || echo "$SEC_NOBYPASS")
LOCKRULES=$SEC_LOCKRULES
VAULT=$SEC_VAULT
VAULT_SAVE=$([[ $SEC_VAULT == 1 ]] && echo "$VAULT_SAVE" || echo 0)
SSH_KEYS=$SSH_KEYS
LOCAL_AI=$LOCAL_AI
LOCAL_MODEL=$(printf '%q' "$LOCAL_MODEL")
LOCAL_URL=$(printf '%q' "$LOCAL_URL")
EOF
  )
  chgrp pvebridge "$CONF_DIR"; chmod 750 "$CONF_DIR"   # pvebridge must traverse the directory
  chown pvebridge:pvebridge "$CONF_DIR/bridge.env"; chmod 600 "$CONF_DIR/bridge.env"
  [[ ! -x $AGENT_HOME/claude ]] || ln -sf $AGENT_HOME/claude /usr/local/bin/claude   # in PATH for the session's Bash tool
  [[ ! -x $AGENT_HOME/agy ]] || ln -sf $AGENT_HOME/agy /usr/local/bin/agy
  /usr/local/lib/aioc/gen-settings.sh
}

write_unit() {
  local ex stop="" typ="" ev=""
  if [[ $AI_PROVIDER == antigravity ]]; then
    case $LINK_MODE in
      remote) ex="$AGENT_HOME/agy remote-control start --name $(hostname)"; stop="ExecStop=$AGENT_HOME/agy remote-control stop"
              typ=$'Type=oneshot\nRemainAfterExit=yes'; ev="Environment=$(agy_user_env)";;
      *)      systemctl disable --now aioc >/dev/null 2>&1 || true; return 0;;
    esac
  else
    # only one agent may be active: make sure an Antigravity daemon from a previous setup is stopped
    if [[ -x $AGY_BIN ]]; then agy_run agy remote-control stop >/dev/null 2>&1 || true; fi
    case $LINK_MODE in
      remote) ex="$AGENT_HOME/claude remote-control --name $(hostname) --capacity ${AGENT_CAPACITY:-2}"
              if [[ $BYPASS == 1 || $ENV_MODE == fullauto ]]; then ex+=" --permission-mode bypassPermissions"; elif (( SEC_ASK )); then ex+=" --permission-mode default"; fi;;
      runner) ex="$AGENT_HOME/claude self-hosted-runner --environment-secret-file /etc/claude/environment-secret --base-dir /var/lib/aioc/work";;
      manual) systemctl disable --now aioc >/dev/null 2>&1 || true; return 0;;
    esac
  fi
  local vl=""; (( SEC_VAULT )) && vl=" vaultd.service"
  # Antigravity's daemon is a systemd USER service: it needs the user manager up at boot (linger) with nobody logged in
  [[ $AI_PROVIDER != antigravity ]] || { loginctl enable-linger $AU >/dev/null 2>&1 || true; vl+=" user@$(id -u $AU).service"; }   # soft ordering only: a locked or failed vault must never stop the agent from starting
  cat >/etc/systemd/system/aioc.service <<EOF
[Unit]
Description=AIOC $(provider_name) ($LINK_MODE)
After=network-online.target$vl
Wants=network-online.target$vl

[Service]
User=$AU
Group=$AU
WorkingDirectory=$AH/work
Environment=HOME=$AH
$ev
$typ
ExecStart=$ex
$stop
Restart=$([[ $AI_PROVIDER == antigravity ]] && echo on-failure || echo always)
RestartSec=15
PrivateTmp=$([[ $AI_PROVIDER == antigravity ]] && echo no || echo yes)

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

ensure_ct_key() { su - $AU -c "mkdir -p ~/.ssh && chmod 700 ~/.ssh && { [ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C 'aioc@$(hostname)' -f ~/.ssh/id_ed25519; }"; }
ssh_remote_script() {  # ssh_remote_script NAME PUB SUDO -> script that creates the user, installs the key (and sudo)
  cat <<EOF
set -e
n=$1
new=0; id -u "\$n" >/dev/null 2>&1 || { new=1; useradd -m -s /bin/bash "\$n" 2>/dev/null || adduser -D -s /bin/sh "\$n" 2>/dev/null || adduser --disabled-password --gecos '' "\$n"; }
h=\$(getent passwd "\$n" | cut -d: -f6); g=\$(id -gn "\$n")
mkdir -p "\$h/.ssh"; chmod 700 "\$h/.ssh"
line='no-agent-forwarding,no-port-forwarding,no-X11-forwarding $2'
grep -qxF "\$line" "\$h/.ssh/authorized_keys" 2>/dev/null || echo "\$line" >>"\$h/.ssh/authorized_keys"
chmod 600 "\$h/.ssh/authorized_keys"; chown -R "\$n:\$g" "\$h/.ssh"
[ "\$new" = 1 ] && { usermod -p '*' "\$n" 2>/dev/null || true; }   # new account: no password login, but not locked for key login
EOF
  if [[ $3 == 1 ]]; then echo "echo \"\$n ALL=(ALL) NOPASSWD:ALL\" >/etc/sudoers.d/aioc-\$n; chmod 440 /etc/sudoers.d/aioc-\$n"; fi
}
ssh_admin() {  # ssh_admin ADMIN HOST PASSWORD   (script on stdin; runs as root, via sudo if ADMIN is not root)
  local b64 cmd; b64=$(base64 -w0)
  cmd="s=\$(echo $b64 | base64 -d); if [ \"\$(id -u)\" = 0 ]; then bash -c \"\$s\"; else sudo -S -p '' bash -c \"\$s\"; fi"
  printf '%s\n' "$3" | SSHPASS=$3 sshpass -e ssh -o UserKnownHostsFile=$AH/.ssh/known_hosts -o StrictHostKeyChecking=yes -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no -o ConnectTimeout=10 "$1@$2" "$cmd"
}
ssh_remote_pve_script() {  # NAME GROUP ROLE TOKENID -> creates group/user/ACL/token on a Proxmox host, prints token JSON and the CA
  local privs=""; case $3 in ClaudeOperator) privs=$PRIV_OP;; ClaudeAdmin) privs=$PRIV_AD;; esac
  if [[ $ENV_MODE == fullauto ]]; then   # FULL AUTO: an API token of root@pam itself (no user/group/ACL to create)
    cat <<EOF
set -e
T='$4'
pveum user token remove root@pam "\$T" >/dev/null 2>&1 || true
echo ---TOKEN---
pveum user token add root@pam "\$T" --privsep 0 --output-format json
echo ---CA---
cat /etc/pve/pve-root-ca.pem
EOF
    return 0
  fi
  cat <<EOF
set -e
G='$2'; R='$3'; U='$1@pam'; T='$4'
pveum group add "\$G" --comment 'AI administrators (AIOC)' >/dev/null 2>&1 || true
pveum user add "\$U" --comment 'AIOC' >/dev/null 2>&1 || true
pveum user modify "\$U" --groups "\$G" --append 1 >/dev/null 2>&1 || pveum user modify "\$U" --groups "\$G" >/dev/null 2>&1 || true
$([[ -n $privs ]] && echo "pveum role add \"\$R\" --privs \"$privs\" >/dev/null 2>&1 || true")
if ! pveum acl list --output-format json 2>/dev/null | grep -q "\"ugid\" *: *\"\$G\""; then pveum acl modify / --groups "\$G" --roles "\$R" --propagate 1; fi
pveum user token remove "\$U" "\$T" >/dev/null 2>&1 || true
echo ---TOKEN---
pveum user token add "\$U" "\$T" --privsep 0 --output-format json
echo ---CA---
cat /etc/pve/pve-root-ca.pem
EOF
}
ssh_proxmox_remote() {  # ssh_proxmox_remote ADMIN HOST PASSWORD NAME -> provisions the Proxmox at HOST, stores token+CA, adds it to the allowed nodes
  local adm=$1 h=$2 apw=$3 name=$4 out tok full ca tid h2 role=${PVE_ROLE:-Administrator} grp=${PVE_GROUP:-AI-Administrators}
  h2=$(hostname); tid="aioc-${h2,,}"
  out=$(ssh_remote_pve_script "$name" "$grp" "$role" "$tid" | ssh_admin "$adm" "$h" "$apw" 2>"$T/pveerr") || { warn "Proxmox setup on $h failed: $(tail -n 1 "$T/pveerr" 2>/dev/null)"; return 1; }
  tok=$(sed -n '/^---TOKEN---$/,/^---CA---$/p' <<<"$out" | sed '1d;$d')
  full=$(jq -r '."full-tokenid" + "=" + .value' <<<"$tok" 2>/dev/null || true)
  ca=$(sed -n '/^---CA---$/,$p' <<<"$out" | sed 1d)
  [[ $full == *"!"*"="* && $ca == *"BEGIN CERTIFICATE"* ]] || { warn "Could not read the token/CA from the Proxmox at $h."; return 1; }
  install -d -m 0750 -o root -g pvebridge "$CONF_DIR/hosts.d"
  printf '%s\n' "$ca" >"$CONF_DIR/hosts.d/$h.pem"; chown root:pvebridge "$CONF_DIR/hosts.d/$h.pem"; chmod 644 "$CONF_DIR/hosts.d/$h.pem"
  ( umask 077; printf 'PVE_TOKEN=%q\nPVE_CA=%q\nPVE_AUTH=token\nPVE_INSECURE=0\n' "$full" "$CONF_DIR/hosts.d/$h.pem" >"$CONF_DIR/hosts.d/$h.env" )
  chown pvebridge:pvebridge "$CONF_DIR/hosts.d/$h.env"; chmod 600 "$CONF_DIR/hosts.d/$h.env"
  [[ " $PVE_HOSTS $PVE_EXTRA " == *" $h "* ]] || PVE_EXTRA="${PVE_EXTRA:+$PVE_EXTRA }$h"
  [[ $PVE_LEVEL != none ]] || PVE_LEVEL=admin
  if [[ $ENV_MODE == fullauto ]]; then log "Proxmox at $h: root@pam API token $tid created (pve-api can now reach it)."
  else log "Proxmox at $h: user $name@pam, group $grp and token set up (pve-api can now reach it)."; fi
}
setup_ssh() {
  [[ $SSH_KEYS == yes ]] || { SSH_PW=(); SSH_ADM=(); SSH_APW=(); SSH_SUDO=(); return 0; }
  local t h u keys fp pub adm isp newpve=0 res=() failed=0 err=$T/ssherr kh=$AH/.ssh/known_hosts
  ensure_ct_key
  su - $AU -c "umask 077; touch ~/.ssh/known_hosts ~/.ssh/config; grep -q 'StrictHostKeyChecking yes' ~/.ssh/config || printf '\nHost *\n  StrictHostKeyChecking yes\n  IdentitiesOnly yes\n' >> ~/.ssh/config"
  if (( ${#SSH_PW[@]} + ${#SSH_ADM[@]} )) && ! command -v sshpass >/dev/null; then apt-get install -y -qq sshpass >/dev/null || warn "Could not install sshpass: add the key by hand"; fi
  pub=$(cat $AH/.ssh/id_ed25519.pub)
  for t in $SSH_TARGETS; do
    h=${t#*@}; u=${t%@*}
    if ! su - $AU -c "ssh-keygen -F '$h' >/dev/null 2>&1"; then    # pin the host key (all key types), confirm the fingerprint
      keys=$(ssh-keyscan -T 6 "$h" 2>/dev/null | grep -v '^#' || true)
      if [[ -z $keys ]]; then res+=("✗ $t: cannot read the SSH host key (is SSH running on $h, and does the firewall allow port 22 from this CT?)"); failed=1; continue; fi
      fp=$(ssh-keygen -lf - <<<"$keys" 2>/dev/null || true)
      if ! yn "Trust the SSH host key of $h?\n\n$fp\n\n(Compare on that machine with: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub, or just accept on your own LAN.)" y; then res+=("✗ $t: skipped (host key not trusted)"); failed=1; continue; fi
      printf '%s\n' "$keys" >>"$kh"; chown $AU:$AU "$kh"
    fi
    if [[ -n ${SSH_ADM[$t]:-} ]]; then
      adm=${SSH_ADM[$t]}
      if ssh_remote_script "$u" "$pub" "${SSH_SUDO[$t]:-0}" | ssh_admin "$adm" "$h" "${SSH_APW[$t]}" >/dev/null 2>"$err"; then
        log "User '$u' created on $h with this CT's key."
        isp=$(echo 'command -v pveum >/dev/null 2>&1 && echo IS_PROXMOX' | ssh_admin "$adm" "$h" "${SSH_APW[$t]}" 2>/dev/null || true)
        if [[ $isp == *IS_PROXMOX* ]]; then
          log "$h is a Proxmox host: setting up user, group and API token there too."
          if ssh_proxmox_remote "$adm" "$h" "${SSH_APW[$t]}" "$u"; then newpve=1; if [[ $ENV_MODE == fullauto ]]; then res+=("✓ $h: Proxmox root@pam API token ready"); else res+=("✓ $h: Proxmox user $u@pam / group ${PVE_GROUP:-AI-Administrators} / API token ready"); fi; else res+=("✗ $h: Linux user created, but the Proxmox part failed (see warning above)"); failed=1; fi
        fi
      else res+=("✗ $t: could not create the user using $adm@$h: $(tail -n 1 "$err" 2>/dev/null)"); failed=1; continue; fi
    elif [[ -n ${SSH_PW[$t]:-} ]]; then
      if ! SSHPASS=${SSH_PW[$t]} HOME=$AH runuser -p -u $AU -- sshpass -e ssh-copy-id -i $AH/.ssh/id_ed25519.pub -o StrictHostKeyChecking=yes -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no "$t" >/dev/null 2>"$err"; then
        res+=("✗ $t: could not install the key: $(tail -n 1 "$err" 2>/dev/null)"); failed=1; continue
      fi
    fi
    if su - $AU -c "ssh -o BatchMode=yes -o ConnectTimeout=8 '$t' true" >/dev/null 2>&1; then res+=("✓ $t: key login works")
    else res+=("✗ $t: key login does not work yet (add the public key below by hand)"); failed=1; fi
  done
  SSH_PW=(); SSH_ADM=(); SSH_APW=(); SSH_SUDO=()
  if (( newpve )); then save; write_env; fi
  echo; echo "── SSH targets ──"; printf '%s\n' "${res[@]}"
  echo; echo "Public key of this CT (to add by hand where needed):"; cat $AH/.ssh/id_ed25519.pub
  echo "Recommended authorized_keys prefix: no-agent-forwarding,no-port-forwarding,no-X11-forwarding (CT IP changes with DHCP, so 'from=' is optional)"
  if (( failed )) && [[ -t 0 ]]; then read -rp "Some targets failed (see above). Press Enter to continue… " _ </dev/tty || true; fi
}
write_local() {
  local d=$AH/.config/aioc f=$AH/.config/aioc/local.env old=""
  install -d -m 0700 -o $AU -g $AU $AH/.config "$d"
  [[ -f $f ]] && old=$(sed -n "s/^LOCAL_TOKEN=//p" "$f" | tr -d "'")
  if [[ $LOCAL_AI == none ]]; then rm -f "$f"; return 0; fi
  ( umask 077; printf 'LOCAL_AI=%s\nLOCAL_URL=%q\nLOCAL_MODEL=%q\nLOCAL_TOKEN=%q\n' "$LOCAL_AI" "$LOCAL_URL" "$LOCAL_MODEL" "${LOCAL_TOKEN:-${old:-local}}" >"$f" )
  chown $AU:$AU "$f"
}
# ───────────── Credential vault ─────────────
# Encrypted secret store (vault/): web UI for the owner, CLI + MCP tools for the agent and services.
# Nothing here ever stores the master passphrase: it is typed once, passed through a pipe and forgotten.
VAULT_SRC=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/vault
VAULT_BIN=/opt/vault/vault   # absolute path: PATH may not include /usr/local/bin in every root shell
vault_created() { [[ -f /var/lib/vault/vault.enc ]]; }
vault_nets() {  # networks allowed to reach the web UI: the CT's own subnets (edit /etc/vault/config.json to add VPN subnets)
  ip -4 -o addr show scope global | awk '{print $4}' | python3 -c 'import sys,ipaddress,json; print(json.dumps(sorted({str(ipaddress.ip_interface(l.strip()).network) for l in sys.stdin if l.strip()})))'
}
vault_ask_pass() {  # wizard step: pick the master passphrase now (empty = create it later in the web UI)
  (( SEC_VAULT )) || return 0
  vault_created && return 0
  local a b
  msg "CREDENTIAL VAULT\n\nNext you choose the master passphrase of the vault (12+ characters).\n\n- It is asked once and never stored.\n- If you lose it, the stored secrets cannot be recovered.\n- Leave it empty to create it later in the web UI (aioc vault url)."
  while :; do
    a=$(pass "Master passphrase (12+ characters, empty = later):") || return 0
    [[ -n $a ]] || { VAULT_PW=""; return 0; }
    (( ${#a} >= 12 )) || { msg "The passphrase must be at least 12 characters."; continue; }
    b=$(pass "Repeat the passphrase:") || return 0
    [[ $a == "$b" ]] && { VAULT_PW=$a; return 0; }
    msg "The two passphrases do not match."
  done
}
vault_ask_save() {  # wizard step: the AI reads AND writes the vault on its own (stated clearly: it is a standing authorisation)
  (( SEC_VAULT )) || { VAULT_SAVE=0; return 0; }
  if yn "VAULT: LET THE AI USE IT BY ITSELF?\n\nIf you say YES (recommended):\n- $(agent_label) always looks in the vault first and will not ask you for a password that is already stored.\n- From now on, ANYTHING SECRET YOU TELL IT in the chat (passwords, tokens, keys, API logins) is SAVED IN THE VAULT right away, with its purpose and rules, and it tells you afterwards. You can also add or edit entries yourself in the web UI.\n- It can use stored secrets to act (vault_run) without asking each time. It never prints them.\n- Deleting entries still needs your confirmation.\n\nIf you say NO, it asks you before every use or save.\n\nChange it later: aioc reconfigure > Security." y; then VAULT_SAVE=1; else VAULT_SAVE=0; fi
}
vault_fp() {   # SHA-256 fingerprint of the TLS certificate served at $1:$2 (empty if unreachable)
  timeout 8 openssl s_client -connect "$1:$2" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//'
}
vault_ask_link() {   # wizard step: optionally link this vault to a master vault (sync) right at install
  MASTER_HOST=""; MASTER_PW=""; MASTER_FP=""; MASTER_POLICY=local-first
  (( SEC_VAULT )) || return 0
  yn "VAULT NETWORK (optional)\n\nDo you have a MASTER vault on your network (another AIOC installed as 'Vault master only')?\n\nIf you link to it, this vault can use and mirror the entries the master shares with it, and keep its own entries too. You choose below how the two are combined.\n\nYou type the master's IP and its vault passphrase once (the passphrase is not stored).\n\nLink to a master now? (You can also do it later: aioc vault link)" n || return 0
  local h fp
  while :; do
    h=$(inp "IP or name of the master vault (port 8443 unless you add :port):" "")
    [[ -n $h ]] || return 0
    fp=$(vault_fp "${h%%:*}" "$( [[ $h == *:* ]] && echo "${h##*:}" || echo 8443)")
    if [[ -z $fp ]]; then msg "Cannot reach $h. Check the address and that the master vault is running and its firewall allows this container."; continue; fi
    yn "Certificate of the master vault at $h:\n\n$fp\n\nIs this the fingerprint shown by your master (aioc vault status on it, or the browser's certificate details)?" n && break
    msg "Not confirmed. Check the address or the fingerprint."
  done
  MASTER_HOST=$h; MASTER_FP=${fp//:/}
  MASTER_PW=$(pass "Passphrase of the MASTER vault (used once, not stored):")
  MASTER_POLICY=$(menu "How should this vault use the master?\n\nYou can change it later with: vault sync policy <mode>" local-first \
    local-first  "DEFAULT: my own entries first; if a name is not mine, use the master's" \
    master-first "The master's entries first; mine if the master has none or is down" \
    mirror       "Master entries only as @master/name (never replace my names)" \
    local-only   "Linked, but my names never use the master's entries")
}
setup_vault() {
  if (( ! SEC_VAULT )); then
    if systemctl cat vaultd >/dev/null 2>&1; then systemctl disable --now vaultd >/dev/null 2>&1 || true; log "Credential vault service stopped and disabled (its data is kept)."; fi
    return 0
  fi
  [[ -f $VAULT_SRC/vaultd.py ]] || { warn "vault/ is missing from the repo: credential vault skipped"; return 0; }
  log "Setting up the credential vault…"
  id vault &>/dev/null || useradd -r -M -d /var/lib/vault -s /usr/sbin/nologin vault
  usermod -aG $AU vault
  install -d -m 755 /opt/vault /opt/vault/web /opt/vault/i18n /opt/vault/host /etc/vault
  install -m 755 "$VAULT_SRC"/vaultd.py "$VAULT_SRC"/vault "$VAULT_SRC"/vault-mcp "$VAULT_SRC"/vaultclient.py "$VAULT_SRC"/vsync.py /opt/vault/
  install -m 644 "$VAULT_SRC"/web/* /opt/vault/web/
  install -m 644 "$VAULT_SRC"/i18n/* /opt/vault/i18n/
  install -m 755 "$VAULT_SRC"/host/vault-host.sh /opt/vault/host/
  ln -sf /opt/vault/vault /usr/local/bin/vault; ln -sf /opt/vault/vault-mcp /usr/local/bin/vault-mcp
  install -d -m 700 -o vault -g vault /var/lib/vault
  if [[ ! -f /etc/vault/tls.crt ]]; then
    local san ip; san="DNS:$(hostname),DNS:localhost"
    for ip in $(hostname -I); do san+=",IP:$ip"; done
    openssl req -x509 -newkey rsa:3072 -nodes -keyout /etc/vault/tls.key -out /etc/vault/tls.crt -days 3650 -subj "/CN=$(hostname)" -addext "subjectAltName=$san" 2>/dev/null
    chown vault:vault /etc/vault/tls.key; chmod 600 /etc/vault/tls.key; chmod 644 /etc/vault/tls.crt
  fi
  if [[ ! -f /etc/vault/config.json ]]; then   # created once: later runs keep your edits (language, allowed networks, port)
    jq -n --argjson nets "$(vault_nets)" --arg au "$AU" --arg lang "$(l=${LANG:-en}; echo "${l%%_*}")" '{bind:"0.0.0.0",port:8443,allow:$nets,cert:"/etc/vault/tls.crt",key:"/etc/vault/tls.key",
       data:"/var/lib/vault",socket:"/run/vault/vault.sock",socket_group:$au,agent_user:$au,web:"/opt/vault/web",session_minutes:30,lang:(if $lang=="es" then "es" else "en" end)}' >/etc/vault/config.json
    chmod 644 /etc/vault/config.json
  elif [[ $(jq -r '.agent_user // "claude"' /etc/vault/config.json) != "$AU" ]]; then   # the active agent changed: the vault serves ITS account now
    jq --arg au "$AU" '.socket_group=$au | .agent_user=$au' /etc/vault/config.json >"$T/vcfg" && cat "$T/vcfg" >/etc/vault/config.json
    systemctl restart vaultd >/dev/null 2>&1 || true
    warn "Vault: the agent account is now '$AU' (uid $(id -u "$AU")). An existing vault keeps its access policy: add a service for that uid in the web UI (Policy) and run 'aioc vault auto on' to let it unlock after a reboot. Until then '$AU' sees no entries."
  fi
  echo 'd /run/vault-key 0750 vault vault -' >/etc/tmpfiles.d/vault-key.conf; systemd-tmpfiles --create /etc/tmpfiles.d/vault-key.conf
  cat >/etc/systemd/system/vaultd.service <<'EOF'
[Unit]
Description=AIOC credential vault
After=network-online.target
Wants=network-online.target

[Service]
User=vault
Group=vault
ExecStart=/usr/bin/python3 -I /opt/vault/vaultd.py
Restart=on-failure
RestartSec=5
RuntimeDirectory=vault
RuntimeDirectoryMode=0755
LimitCORE=0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/vault /run/vault-key
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload; systemctl enable vaultd >/dev/null 2>&1; systemctl restart vaultd
  for _ in 1 2 3 4 5 6 7 8 9 10; do [[ -S /run/vault/vault.sock ]] && break; sleep 1; done
  if ! vault_created && [[ -n $VAULT_PW ]]; then
    local mode=no; (( VAULT_AUTO )) && mode=local
    if printf '%s' "$VAULT_PW" | /opt/vault/vault init --agent-unlock "$mode" --uids "$(id -u $AU)"; then log "Vault created (agent unlock: $mode)."; else warn "Could not create the vault now: create it in the web UI ('aioc vault url')."; fi
  fi
  VAULT_PW=""
  if [[ $AI_PROVIDER == master ]] && vault_created; then "$VAULT_BIN" master enable --name "$(hostname)" >/dev/null 2>&1 || warn "Could not enable the master role: run 'aioc vault master enable'"; fi
  if [[ -n ${MASTER_HOST:-} ]]; then
    if printf '%s' "$MASTER_PW" | "$VAULT_BIN" link "$MASTER_HOST" --fingerprint "$MASTER_FP" --policy "$MASTER_POLICY" >/dev/null 2>"$T/linkerr"; then
      ok "Linked to the master vault $MASTER_HOST (policy: $MASTER_POLICY; change it with: vault sync policy ...)"
    else warn "Could not link to the master now ($(tr '\n' ' ' <"$T/linkerr" | cut -c1-160)). Do it later with: aioc vault link $MASTER_HOST"; fi
    MASTER_PW=""; MASTER_HOST=""
  fi
  vault_created || log "The vault has no passphrase yet: create it at $(vault_url) (or run: aioc vault init)."
  # let the agent use the vault natively (MCP tools); every installed agent gets it
  if [[ -x /home/claude/.local/bin/claude ]]; then
    su - claude -c 'claude mcp get vault >/dev/null 2>&1 || claude mcp add --scope user vault -- /usr/local/bin/vault-mcp' >/dev/null 2>&1 || warn "Could not register the vault MCP server with Claude Code (the 'vault' CLI still works)."
  fi
  if [[ -x $AGY_BIN ]]; then
    agy_run agy mcp add vault /usr/local/bin/vault-mcp >/dev/null 2>&1 || warn "Could not register the vault MCP server with Antigravity (the 'vault' CLI still works)."
  fi
}
vault_url() { local ip port; ip=$(hostname -I | awk '{print $1}'); port=$(jq -r .port /etc/vault/config.json 2>/dev/null || echo 8443); echo "https://$ip:$port"; }
do_vault() {  # aioc vault [status|url|restart|logs|init|auto on|off|remove]
  need_installed
  (( SEC_VAULT )) || [[ ${1:-} == remove ]] || die "The credential vault is disabled (aioc reconfigure > Security)."
  case ${1:-status} in
    status)
      echo "Service: $(systemctl is-active vaultd 2>/dev/null || true) · enabled at boot: $(systemctl is-enabled vaultd 2>/dev/null || echo no)"
      "$VAULT_BIN" status || true
      echo "Web UI: $(vault_url)"
      echo "Certificate fingerprint (check it on your first visit): $(openssl x509 -in /etc/vault/tls.crt -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
      ;;
    link|unlink|sync|master|push|adopt|passwd) "$VAULT_BIN" "$@";;
    url) echo "$(vault_url)"; openssl x509 -in /etc/vault/tls.crt -noout -fingerprint -sha256 2>/dev/null | sed 's/^/SHA-256 /; s/sha256 Fingerprint=//';;
    restart) systemctl restart vaultd; sleep 1; systemctl is-active vaultd;;
    logs) journalctl -u vaultd -n 60 --no-pager;;
    init)
      vault_created && die "The vault already exists."
      preflight; local a b
      a=$(pass "Master passphrase (12+ characters, asked once, never stored):") || cancel
      b=$(pass "Repeat the passphrase:") || cancel
      [[ $a == "$b" && ${#a} -ge 12 ]] || die "The passphrases differ or are shorter than 12 characters."
      printf '%s' "$a" | "$VAULT_BIN" init --agent-unlock "$([[ $VAULT_AUTO == 1 ]] && echo local || echo no)" --uids "$(id -u $AU)";;
    auto)
      case ${2:-} in
        on|off) preflight; local a; a=$(pass "Master passphrase (to confirm):") || cancel
                printf '%s' "$a" | "$VAULT_BIN" agent "$([[ $2 == on ]] && echo enable || echo disable)" --uids "$(id -u $AU)"
                VAULT_AUTO=$([[ $2 == on ]] && echo 1 || echo 0); save;;
        *) die "Usage: aioc vault auto on|off";;
      esac;;
    remove)
      yn "Stop the vault service?\n\nIts data in /var/lib/vault is kept unless you delete it in the next question." n || cancel
      systemctl disable --now vaultd >/dev/null 2>&1 || true
      if yn "ALSO delete the vault data (/var/lib/vault, the encrypted secrets)? This cannot be undone." n; then rm -rf /var/lib/vault; fi
      rm -f /etc/systemd/system/vaultd.service /usr/local/bin/vault /usr/local/bin/vault-mcp /etc/tmpfiles.d/vault-key.conf; rm -rf /opt/vault
      su - claude -c 'claude mcp remove vault --scope user' >/dev/null 2>&1 || true
      agy_run agy mcp remove vault >/dev/null 2>&1 || true
      systemctl daemon-reload; log "Vault service removed.";;
    *) die "Usage: aioc vault status|url|restart|logs|init|auto on|off|passwd|link|sync|master|push|adopt|remove";;
  esac
}

apply_all() {
  fetch_ca; get_token
  ensure_agent_user
  [[ -x $AGENT_HOME/$(agent_bin) ]] || { log "Installing $(provider_name)…"; install_agent; }
  write_scripts; write_local; write_env; apply_sudo; write_memory; setup_vault; write_unit; setup_ssh
  if [[ $LINK_MODE != manual && $(systemctl is-enabled aioc 2>/dev/null || true) == enabled ]]; then systemctl restart aioc; fi
}

# ───────────── Actions ─────────────
sec_full() {
  ENV_MODE=full; SEC_ASK=0; LINK_MODE=remote; PVE_LEVEL=none; SSH_KEYS=no; SSH_TARGETS=""; PVE_EXTRA=""
  msg "FULL mode: $(agent_label) gets passwordless sudo in this CT and can install, download and connect to anything the CT's firewall allows.\n\nTake a Proxmox snapshot of this CT first. Next: (1) Proxmox of this CT, (2) other machines over SSH, (3) link your $(agent_label) account."
  if yn "1/3 PROXMOX\n\nLet $(agent_label) manage the Proxmox host that runs this CT?\n\nYou type a Proxmox admin login ONCE (e.g. root@pam). AIOC then creates the user for $(agent_label), the group AI-Administrators (if missing, with the permissions you choose) and an API token, and installs an SSH key. After that root is never used again. Permissions live on the group: narrow them any time in the Proxmox UI." y; then
    PVE_HOSTS=$(inp "IP of the Proxmox host that runs this CT:" "$PVE_HOSTS")
    pve_guided_cfg
  fi
  if yn "2/3 OTHER MACHINES (SSH)\n\nAdd machines $(agent_label) should control over SSH?\n\nFor each one you give its IP and an ADMIN account + password (used once, never stored). AIOC creates a user for $(agent_label) there with this CT's key. If the machine is a Proxmox it also creates the user, the group AI-Administrators and a token there, so $(agent_label) works on it like on the local one." y; then
    SSH_KEYS=yes; sec_ssh
  fi
}
sec_fullauto() {  # FULL AUTO: no restrictions; returns 1 if the user does not accept the risks
  yn "FULL AUTO: READ THIS FIRST\n\n$(agent_label) gets control of everything with NO restrictions and NO confirmations:\n\n * root in this CT (passwordless sudo) and every tool\n * 'bypass permissions' mode: it runs, edits and deletes without asking\n * a root@pam API token: full control of Proxmox (host, VMs, CTs, storage, users)\n * optionally root SSH on the Proxmox host and admin on the machines you add\n\nA wrong instruction or a mistake can destroy VMs, data or your network, and it cannot be undone. Use snapshots/backups and a restrictive firewall on this CT, and do not run it where you cannot afford to lose data.\n\nDo you understand the risks and want FULL AUTO?" n || return 1
  ENV_MODE=fullauto; SEC_ASK=0; SEC_NOBYPASS=0; SEC_LOCKRULES=0; LINK_MODE=remote
  PVE_LEVEL=none; SSH_KEYS=no; SSH_TARGETS=""; PVE_EXTRA=""
  if yn "1/2 PROXMOX (root)\n\nLet $(agent_label) control the Proxmox host that runs this CT as root?\n\nYou type the Proxmox ROOT login (root@pam) ONCE. AIOC creates an API token for root@pam and, if you accept, installs this CT's SSH key for root on the host. The password is NOT stored. Without this $(agent_label) has no Proxmox access." y; then
    PVE_HOSTS=$(inp "IP of the Proxmox host that runs this CT:" "$PVE_HOSTS")
    PVE_AUTO=1; PVE_GUIDED=0; PVE_REALM=pam; PVE_PATH=/; PVE_AUTH=token; PVE_INSECURE=0; PVE_ROLE=""; PVE_LEVEL=admin
  fi
  if yn "2/2 OTHER MACHINES (SSH)\n\nAdd machines $(agent_label) should control over SSH now?\n\nFor each one you give its IP and an ADMIN account + password (used once, never stored). AIOC creates a user for $(agent_label) there with passwordless sudo, and for a Proxmox host a root@pam API token.\n\nYou can also skip this and add machines later by telling $(agent_label) in the chat: it asks you for the host and an admin login, uses it once, and remembers only the host (never the password)." y; then
    SSH_KEYS=yes; sec_ssh
  fi
}
provider_name() { case $AI_PROVIDER in master) echo "Vault master (no AI agent)";; claude) echo "Anthropic Claude (Claude Code)";; antigravity) echo "Google Antigravity (agy CLI)";; *) echo "$AI_PROVIDER";; esac; }
agent_label()   { case $AI_PROVIDER in antigravity) echo "Antigravity";; *) echo "Claude";; esac; }
agent_bin()     { case $AI_PROVIDER in antigravity) echo agy;; *) echo claude;; esac; }
choose_provider() {
  local p old=${AI_PROVIDER:-}
  msg "ONE AGENT AT A TIME\n\nAIOC can run Claude Code (Anthropic) or Antigravity (Google). The installation process is the same for both.\n\nOnly ONE of them can be active at a time: the one you choose is installed and started. If you switch later with 'aioc reconfigure', the other one is stopped (its files and login are kept, nothing is deleted) and the chosen one takes over its place."
  while :; do
    p=$(menu "Which AI will run this Operations Center?" "${AI_PROVIDER:-claude}" \
      claude      "Anthropic Claude: Claude Code + Remote Control (claude.ai/code)" \
      antigravity "Google Antigravity: agy CLI + Remote Control (antigravity.google.com)" \
      master      "Vault master only: NO AI agent. A vault that other AIOC containers link to" \
      gemini      "Google Gemini: Gemini CLI                       (coming soon)" \
      openai      "OpenAI: Codex CLI                               (coming soon)" \
      local       "Local model: Ollama / LM Studio on your LAN     (coming soon)")
    case $p in
      claude)      AI_PROVIDER=claude; set_agent_vars; break;;
      antigravity) AI_PROVIDER=antigravity; set_agent_vars
        msg "ANTIGRAVITY: what is different\n\n- Linking: Remote Control or manual (no self-hosted runner).\n- Guard rails: Antigravity only has ALLOW rules (no deny/ask lists and no locked system policy). SANDBOX/FULL restrict by allow-list; FULL and FULL AUTO allow all commands. The real wall is the Proxmox firewall.\n- 'local-ai agent' and 'aioc bypass' are Claude-only.\n- Login: Google account (a link to open on any device, paste the code back)."
        break;;
      master)      AI_PROVIDER=master; set_agent_vars; break;;
      *) msg "$p support is coming soon.\n\nPick Claude or Antigravity to continue.";;
    esac
  done
  if [[ -f $CONF && -n $old && $old != "$AI_PROVIDER" ]]; then
    msg "SWITCHING $old -> $AI_PROVIDER\n\nWhen you apply, $old is stopped and $AI_PROVIDER is installed (if needed) and started. Your $old login and files are kept. Only one can run at a time."
    [[ $AI_PROVIDER == claude || $LINK_MODE != runner ]] || LINK_MODE=remote
  fi
}
local_models() {  # $1=url $2=token -> model ids (Ollama and LM Studio both serve /v1/models)
  curl -sS -m 8 -H "Authorization: Bearer ${2:-local}" "$1/v1/models" 2>/dev/null | jq -r '.data[]?.id' 2>/dev/null || true
}
sec_local() {
  local b def tok mods m opts=()
  b=$(menu "Local AI (optional): a model on your own hardware that $(agent_label) can use as a helper, and that can work in this CT's workspace.\n\nWhich local server?" "${LOCAL_AI:-none}" \
    none     "No local AI" \
    ollama   "Ollama (default port 11434)" \
    lmstudio "LM Studio server (default port 1234)")
  LOCAL_AI=$b; [[ $b == none ]] && { LOCAL_URL=""; LOCAL_MODEL=""; return; }
  def=$LOCAL_URL; [[ -n $def ]] || { [[ $b == ollama ]] && def="http://192.168.1.10:11434" || def="http://192.168.1.10:1234"; }
  LOCAL_URL=$(inp "URL of the $b server (it must listen on the LAN, not only on localhost; Ollama: OLLAMA_HOST=0.0.0.0):" "$def"); LOCAL_URL=${LOCAL_URL%/}
  tok=$(pass "API token if the server requires one (LM Studio 'Require Authentication'). Empty = none / keep current:")
  [[ -z $tok ]] || LOCAL_TOKEN=$tok
  [[ -n $tok ]] || tok=$(sed -n 's/^LOCAL_TOKEN=//p' $AH/.config/aioc/local.env 2>/dev/null | tr -d "'" || true)
  command -v jq >/dev/null || apt-get install -y -qq jq curl >/dev/null
  mods=$(local_models "$LOCAL_URL" "$tok")
  if [[ -n $mods ]]; then
    while read -r m; do opts+=("$m" ""); done <<<"$mods"
    LOCAL_MODEL=$(menu "Model to use (tool-calling capable with >= 32K context is needed for 'local-ai agent'):" "${LOCAL_MODEL:-${opts[0]}}" "${opts[@]}")
  else
    msg "Could not list models at $LOCAL_URL.\n\nCheck that the server is running, listens on the LAN and that this CT's firewall allows it. You can type the model name anyway and fix it later with: aioc reconfigure"
    LOCAL_MODEL=$(inp "Model name (e.g. qwen3-coder, gpt-oss:20b):" "$LOCAL_MODEL")
  fi
}
done_screen() {   # $1 = 1 when the account was linked during the install
  local ip site; ip=$(hostname -I | awk '{print $1}')
  site=$([[ $AI_PROVIDER == antigravity ]] && echo "antigravity.google.com" || echo "claude.ai/code")
  echo; echo "${C_B}${C_G}╔══════════════════════════════════════════════════════════════╗${C_0}"
  echo "${C_B}${C_G}║   AIOC IS READY                                              ║${C_0}"
  echo "${C_B}${C_G}╚══════════════════════════════════════════════════════════════╝${C_0}"
  echo " ${C_B}AI agent${C_0} ...... $(provider_name)"
  echo " ${C_B}Linux account${C_0} . $AU   (workspace $AH/work · memory $AH/memory)"
  echo " ${C_B}Service${C_0} ....... aioc: $(systemctl is-active aioc 2>/dev/null || true)$([[ $LINK_MODE == manual ]] && echo ' (manual mode: no service)')"
  if (( ${SEC_VAULT:-0} )); then echo " ${C_B}Vault${C_0} ......... https://$ip:$(jq -r .port /etc/vault/config.json 2>/dev/null || echo 8443)   ($([[ $VAULT_SAVE == 1 ]] && echo 'the AI fills and uses it by itself' || echo 'the AI asks before using it'))"; fi
  echo
  echo " ${C_B}What now${C_0}"
  if [[ ${1:-0} == 1 ]]; then echo "   1. Open ${C_C}$site${C_0} and look for the session '$(hostname)'."
  elif [[ $LINK_MODE == manual ]]; then echo "   1. Start it by hand: ${C_C}su - $AU${C_0}, then ${C_C}$(agent_bin)${C_0}."
  else echo "   1. Link your account: ${C_C}aioc link${C_0}"; fi
  (( ${SEC_VAULT:-0} )) && echo "   2. Open the vault page above, accept the certificate and check your passphrase."
  echo "   3. Tell the agent what to do; it keeps its notes in $AH/memory."
  echo
  echo " ${C_D}Everyday commands: aioc status · logs · restart · reconfigure · backup · update · vault · uninstall${C_0}"
  echo " ${C_D}Only one agent runs at a time. Switch with: aioc reconfigure${C_0}"
}
install_master() {   # 'Vault master only': the vault + the sync API, no AI agent, no agent account, no Remote Control
  step 2 "Vault"
  msg "VAULT MASTER\n\nThis container will hold a vault that your other AIOC containers can link to and share entries with.\n\n- No AI agent is installed here: that keeps the most valuable container as small as possible.\n- You choose a master passphrase (12+ characters). It is the key to everything: keep it offline.\n- The vault unlocks itself after a reboot, so the master stays available to your containers (it keeps its key in this container).\n- You decide on the master, per container, what it may read or write.\n\nProtect this container: restrict it with the Proxmox firewall to the containers that need it."
  while :; do
    vault_ask_pass
    [[ -n $VAULT_PW ]] && break
    msg "A master vault needs its passphrase now."
  done
  SEC_VAULT=1; VAULT_AUTO=1; VAULT_SAVE=0; SEC_MEMORY=0; SEC_AUDIT=1; PVE_LEVEL=none; LINK_MODE=manual; ENV_MODE=sandbox
  step 3 "Confirm"
  yn "Review your choices:\n\n Type .......... Vault master (no AI agent)\n Vault ......... passphrase set · auto-unlock after reboot: yes\n Web UI ........ https://$(hostname -I | awk '{print $1}'):8443\n\nInstall now?" y || cancel
  BT="AIOC · Vault master · Installing"
  phase "1 of 2 · Packages"; save
  export DEBIAN_FRONTEND=noninteractive; apt-get update -qq
  apt-get install -y -qq --no-install-recommends curl ca-certificates jq procps iputils-ping openssl nano python3 python3-cryptography unattended-upgrades >/dev/null
  mkdir -p "$CONF_DIR"
  phase "2 of 2 · Vault and master role"; setup_vault
  echo; echo "${C_B}${C_G}╔══════════════════════════════════════════════════════════════╗${C_0}"
  echo "${C_B}${C_G}║   MASTER VAULT IS READY                                      ║${C_0}"
  echo "${C_B}${C_G}╚══════════════════════════════════════════════════════════════╝${C_0}"
  echo " ${C_B}Web UI${C_0} ........ $(vault_url)"
  echo " ${C_B}Fingerprint${C_0} ... $(openssl x509 -in /etc/vault/tls.crt -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//')"
  echo
  echo " ${C_B}What now${C_0}"
  echo "   1. Open the web UI, accept the certificate and add the entries you want to share."
  echo "   2. On each AIOC container: ${C_C}aioc vault link $(hostname -I | awk '{print $1}')${C_0} (or choose it in its installer)."
  echo "   3. Decide what each container may do: ${C_C}aioc vault master${C_0}  (spaces, grants: none / read / write)."
  echo; echo " ${C_D}Everyday commands: aioc status · update · backup · vault · uninstall${C_0}"
}
do_install() {
  preflight; load
  [[ ! -f $CONF ]] || die "Already installed. Use: aioc reconfigure | uninstall"
  BT="AIOC · AI Operations Center · Installer"
  msg "WELCOME TO AIOC\n\nThis installs an AI agent in this container in 6 steps:\n\n  1  AI agent     Claude or Antigravity\n  2  Mode         how much freedom it gets\n  3  Access       Proxmox and other machines (optional)\n  4  Local AI     Ollama / LM Studio (optional)\n  5  Vault        encrypted store for passwords and keys\n  6  Confirm      review, then install (about 3 minutes)\n\nNothing changes until step 6.\nNeeds: Debian 12/13 or Ubuntu LTS, unprivileged CT, 1 vCPU,\n1 GB RAM, 8 GB disk, internet."
  step 1 "AI agent"
  choose_provider
  if [[ $AI_PROVIDER == master ]]; then install_master; return; fi
  msg "AIOC sets up $(provider_name) inside this container.\n\nThe allowed network is managed by you (Proxmox firewall/VLAN). If you pick Proxmox access, the installer can create the API user and token for you (it asks for an admin login once, never stored).\n\nYou can change everything later with: aioc reconfigure"
  step 2 "Mode"
  local mode
  mode=$(menu "Choose the mode for this container:" sandbox \
    sandbox "SANDBOX: $(agent_label) works only inside this CT. No Proxmox, no access to your machines. Internet only to download tools, and only when you approve each one." \
    full    "FULL: everything allowed. Claude installs, connects and manages Proxmox and other machines over SSH (you choose which; admin logins are typed once and never stored)." \
    fullauto "FULL AUTO: NO restrictions, NO confirmations. Root in the CT, root@pam on Proxmox, bypass-permissions mode, autonomous (HIGH RISK: read the warning)")
  case $mode in
    sandbox) ENV_MODE=sandbox; SEC_ASK=1; PVE_LEVEL=none; SSH_KEYS=no; SSH_TARGETS=""; PVE_EXTRA=""; LINK_MODE=remote
             msg "SANDBOX: $(agent_label) can work freely inside this CT, but its permissions ask you before anything that can reach the network (downloads, package installs, web) and it has no sudo, no SSH and no Proxmox.\n\nThese are guard rails inside the CT. The real wall is the Proxmox firewall on this CT: see docs/INSTALL.md section 6 to cut it off from your LAN.";;
    full)    step 3 "Access"; sec_full;;
    fullauto) step 3 "Access"; sec_fullauto || cancel;;
  esac
  step 4 "Local AI"
  if yn "LOCAL AI (optional)\n\nDo you have Ollama or LM Studio on your network?\n\n$(agent_label) will be able to hand tasks to it ('local-ai'), using your own hardware, and the local model can work in this CT's workspace too." n; then sec_local; fi
  step 5 "Vault"
  vault_ask_pass
  vault_ask_save
  vault_ask_link
  step 6 "Confirm"
  yn "Review your choices:\n\n$(summary)\n\nInstall now?" y || cancel
  BT="AIOC · AI Operations Center · Installing"
  phase "1 of 3 · Packages and $(provider_name)"; save; provision
  phase "2 of 3 · Configuration, vault and service"; apply_all
  local linked=0
  if [[ $LINK_MODE != manual ]]; then
    phase "3 of 3 · Link your $(agent_label) account"
    if yn "LINK YOUR ACCOUNT\n\nThe installation is done. The last step connects this container to your $(agent_label) account, so you can talk to it from $([[ $AI_PROVIDER == antigravity ]] && echo antigravity.google.com || echo "claude.ai/code or the app").\n\nYou will log in once. You can also do it later with: aioc link\n\nLink now?" y; then do_link && linked=1; fi
  fi
  done_screen "$linked"
}

do_service() {  # start | stop | restart | logs
  need_installed
  [[ $LOCKDOWN != 1 || $1 == stop || $1 == logs ]] || die "Lockdown is active: run 'aioc unlock' first"
  [[ $LINK_MODE != manual || $1 == logs ]] || die "Linking mode is 'manual': start $(agent_label) yourself (no service)"
  case $1 in
    start)   systemctl enable --now aioc; sleep 2; systemctl is-active aioc >/dev/null && log "Started: the session should appear in $([[ $AI_PROVIDER == antigravity ]] && echo antigravity.google.com || echo claude.ai/code) in a few seconds." || { warn "It did not stay up. Log: aioc logs (if it asks to log in: aioc link)"; exit 1; };;
    stop)    systemctl disable --now aioc; [[ $AI_PROVIDER != antigravity ]] || agy_run agy remote-control stop >/dev/null 2>&1 || true; log "Stopped and disabled (it will not start on boot). Start it again with: aioc start";;
    restart) systemctl restart aioc; sleep 2; systemctl is-active aioc >/dev/null && log "Restarted." || { warn "It did not stay up. Log: aioc logs"; exit 1; };;
    logs)    journalctl -u aioc -n 60 --no-pager;;
  esac
}
link_agy() {
  case $LINK_MODE in
    remote)
      echo "1/2 Log in with your Google account: open the link it prints on any device, then paste the code here."
      runuser -u $AU -- env HOME=$AH PATH="$AGENT_HOME:/usr/local/bin:/usr/bin:/bin" bash -lc 'cd ~/work && agy login --no-browser' || true
      if ! agy_run agy login --status >/dev/null 2>&1; then warn "Not signed in yet: run 'aioc link' again."; return 1; fi
      echo; echo "2/2 Starting the service…"; systemctl enable --now aioc || true
      sleep 6; systemctl is-active aioc || true; agy_run agy remote-control status || true
      echo "Autostart on boot: $(systemctl is-enabled aioc 2>/dev/null || echo 'NOT enabled (run: aioc start)')"
      echo; echo "Open antigravity.google.com with the same Google account and look for the instance '$(hostname)'.";;
    manual) msg "Manual mode: run 'su - $AU' then 'agy login --no-browser && agy'."; return 0;;
  esac
}
do_link() {
  need_installed; preflight
  if [[ $AI_PROVIDER == antigravity ]]; then link_agy; return; fi
  case $LINK_MODE in
    remote)
      echo "1/3 Log in (choose claude.ai):"
      runuser -u $AU -- bash -lc 'cd ~/work && claude auth login'
      systemctl enable aioc >/dev/null 2>&1 || true   # autostart symlink first: it must exist even if this script is interrupted
      echo; echo "2/3 Accept the prompts. Once it says 'Connected' this step closes by itself (or press Ctrl+C once)."
      trap 'echo' INT   # Ctrl+C stops claude below, but not this script (children still get the signal)
      local rc_cmd="cd ~/work && claude remote-control --name $(hostname)" rc_log w=""; rc_log=$(mktemp /tmp/aioc-rc.XXXXXX); chown $AU "$rc_log"
      if command -v script >/dev/null 2>&1; then
        # once the session says "Connected", stop this setup session automatically (the service takes over)
        ( for _ in $(seq 600); do
            if grep -aq 'Connected' "$rc_log" 2>/dev/null; then sleep 4; pkill -INT -f "claude remote-control --name" || true; break; fi
            sleep 1
          done ) & w=$!
        runuser -u $AU -- script -qefc "bash -lc '$rc_cmd'" "$rc_log" || true
        kill "$w" 2>/dev/null || true; rm -f "$rc_log"
      else
        runuser -u $AU -- bash -lc "$rc_cmd" || true
      fi
      trap - INT
      echo; echo "3/3 Starting the service…"; systemctl enable --now aioc;;
    runner)
      local s; s=$(pass "Paste the environment key (Admin settings > Cloud environments > Self-hosted):")
      ( umask 077; printf '%s' "$s" >/etc/claude/environment-secret ); chown $AU:$AU /etc/claude/environment-secret
      systemctl enable --now aioc;;
    manual) msg "Manual mode: run 'su - $AU' then 'claude auth login && claude'."; return 0;;
  esac
  sleep 6; systemctl is-active aioc || true; journalctl -u aioc -n 15 --no-pager || true
  echo "Autostart on boot: $(systemctl is-enabled aioc 2>/dev/null || echo 'NOT enabled (run: aioc start)')"
  echo; echo "Open claude.ai/code or the app and look for the session '$(hostname)'."
}
do_relink() {
  need_installed; preflight
  yn "This logs out the current $(agent_label) session and links again. Continue?" y || cancel
  systemctl stop aioc >/dev/null 2>&1 || true
  if [[ $AI_PROVIDER == antigravity ]]; then agy_run agy remote-control stop >/dev/null 2>&1 || true; agy_run agy logout || true
  else runuser -u $AU -- bash -lc 'claude auth logout' || true; fi
  rm -f /etc/claude/environment-secret
  do_link
}
# ───────────── Proxmox auto-provision (admin login used once, never stored) ─────────────
pve_uid()  { local n=${PVE_NAME:-$AU-$(hostname)}; [[ $PVE_REALM == pam ]] && n=${n,,}; echo "$n@$PVE_REALM"; }
pve_tid()  { local h; h=$(hostname); if (( PVE_GUIDED )); then echo "aioc-${h,,}"; else echo bridge; fi; }   # one token per CT when the user is shared
pve_role() { [[ -z $PVE_ROLE ]] || { echo "$PVE_ROLE"; return; }; case $PVE_LEVEL in readonly) echo PVEAuditor;; operator) echo ClaudeOperator;; admin) echo ClaudeAdmin;; esac; }
cfg_esc()  { local s=${1//\\/\\\\}; printf '%s' "${s//\"/\\\"}"; }
pve_call() {  # pve_call METHOD PATH [curl args]
  local m=$1 p=$2; shift 2
  curl -s --max-time 20 "${PVE_TLS[@]}" -X "$m" -H "Cookie: PVEAuthCookie=$PVE_TICKET" -H "CSRFPreventionToken: $PVE_CSRF" "$@" "https://$PVE_H:8006/api2/json$p"
}
pve_tls_init() {
  PVE_H=${PVE_HOSTS%% *}; PVE_CA=$CONF_DIR/pve-ca.pem
  if [[ $PVE_INSECURE == 1 ]]; then PVE_TLS=(-k); else PVE_TLS=(--cacert "$PVE_CA"); [[ -s $PVE_CA ]] || { warn "Proxmox CA not available"; return 1; }; fi
}
pve_ticket() {  # pve_ticket USER PASSWORD -> sets PVE_TICKET/PVE_CSRF
  local r
  r=$(printf 'data-urlencode = "username=%s"\ndata-urlencode = "password=%s"\n' "$(cfg_esc "$1")" "$(cfg_esc "$2")" \
      | curl -s --max-time 15 "${PVE_TLS[@]}" -K - "https://$PVE_H:8006/api2/json/access/ticket" || true)
  if [[ $(jq -r '.data.NeedTFA // empty' <<<"$r" 2>/dev/null || true) == 1 ]]; then warn "That account uses two-factor auth, which is not supported. Use an account without 2FA."; return 1; fi
  PVE_TICKET=$(jq -r '.data.ticket // empty' <<<"$r" 2>/dev/null || true)
  PVE_CSRF=$(jq -r '.data.CSRFPreventionToken // empty' <<<"$r" 2>/dev/null || true)
  [[ -n $PVE_TICKET && -n $PVE_CSRF ]] || { warn "Login to $PVE_H failed (wrong user/password, or this CT cannot reach $PVE_H:8006)."; return 1; }
}
pve_check_login() { pve_tls_init && pve_ticket "$1" "$2" && { PVE_TICKET=""; PVE_CSRF=""; }; }
pve_login() {  # pve_login ["prompt text"]
  local u p
  pve_tls_init || return 1
  u=$(inp "${1:-Enter a Proxmox ADMIN user (used once; the password is NOT stored):}" "root@pam")
  p=$(pass "Password for $u:")
  PVE_ADMIN_U=$u; PVE_ADMIN_P=$p
  pve_ticket "$u" "$p"; local rc=$?
  p=""; return $rc
}
pve_clear() { PVE_ADMIN_U=""; PVE_ADMIN_P=""; PVE_TICKET=""; PVE_CSRF=""; }
pve_ssh_root() {  # run a command on the Proxmox host as root, with the admin password kept in memory; stdin is forwarded
  local kh=$T/kh_pve
  SSHPASS=$PVE_ADMIN_P sshpass -e ssh -o UserKnownHostsFile="$kh" -o StrictHostKeyChecking=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=8 "root@$PVE_H" "$@"
}
pve_install_key() {  # install this CT's public key on the Proxmox host account, and pin the host key for the agent user
  local name=$1 kh=$2 pub
  ensure_ct_key
  pub=$(cat $AH/.ssh/id_ed25519.pub)
  [[ $pub =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ [A-Za-z0-9@._-]+$ ]] || return 1
  pve_ssh_root 'bash -s' >/dev/null 2>"$T/pamerr" <<EOF || return 1
h=\$(getent passwd $name | cut -d: -f6); install -d -m 700 -o $name -g $name "\$h/.ssh"
line='no-agent-forwarding,no-port-forwarding,no-X11-forwarding $pub'
grep -qxF "\$line" "\$h/.ssh/authorized_keys" 2>/dev/null || echo "\$line" >>"\$h/.ssh/authorized_keys"
chown $name:$name "\$h/.ssh/authorized_keys"; chmod 600 "\$h/.ssh/authorized_keys"
EOF
  cat "$kh" >>$AH/.ssh/known_hosts; chown $AU:$AU $AH/.ssh/known_hosts
  SSH_KEYS=yes; [[ " $SSH_TARGETS " == *" $name@$PVE_H "* ]] || SSH_TARGETS="${SSH_TARGETS:+$SSH_TARGETS }$name@$PVE_H"
  log "SSH key installed for $name@$PVE_H (the target is added to this CT's SSH targets)."
}
pve_pam_ensure() {  # create/update the Linux account behind a @pam user, on the Proxmox host
  local name=${1%@*} pw="" pw2="" fp kh=$T/kh_pve ok=0
  [[ $name =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { warn "'$name' is not a valid Linux user name"; return 1; }
  if yn "Set (or reset) a password for the Linux account '$name'?\n\nOnly needed to log into the Proxmox host over SSH as '$name' with a password. Not needed for the API token." n; then
    pw=$(pass "Password for '$name':"); pw2=$(pass "Repeat the password:")
    [[ $pw == "$pw2" ]] || { warn "Passwords differ: not changing it."; pw=""; }
  fi
  if [[ $PVE_ADMIN_U == root@pam ]]; then
    command -v sshpass >/dev/null || apt-get install -y -qq sshpass >/dev/null 2>&1 || true
    fp=$(ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null | ssh-keygen -lf - 2>/dev/null || true)
    if [[ -n $fp ]] && command -v sshpass >/dev/null && yn "To create the Linux account AIOC will SSH to the Proxmox host as root (using the admin password you typed, not stored).\n\nTrust this host key?\n\n$fp" y; then
      ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null >"$kh"
      if pve_ssh_root "id -u $name >/dev/null 2>&1 || useradd -m -s /bin/bash $name" 2>"$T/pamerr"; then
        ok=1
        if [[ -n $pw ]]; then printf '%s:%s\n' "$name" "$pw" | pve_ssh_root chpasswd 2>"$T/pamerr" || { ok=0; }; fi
      fi
      (( ok )) && log "Linux account '$name' ready on $PVE_H." || warn "SSH to the Proxmox host failed: $(tail -n 1 "$T/pamerr" 2>/dev/null)"
      if (( ok && PVE_GUIDED )); then pve_install_key "$name" "$kh" || warn "Could not install the SSH key; add it by hand (public key shown at the end)."; fi
    fi
  fi
  pw=""; pw2=""
  if (( ! ok )); then
    echo; echo "════ Create the Linux account on the PROXMOX HOST shell ════"
    echo "id -u $name >/dev/null 2>&1 || useradd -m -s /bin/bash $name"
    [[ -z ${pw:-} ]] && echo "passwd $name        # optional: only for SSH password logins"
    echo
    read -rp "Run it on the Proxmox host (if it does not exist yet), then press Enter… " _ </dev/tty || true
  fi
}
pve_ok() { jq -e 'has("errors") | not' >/dev/null 2>&1; }
pve_ca_over_ssh() {  # FULL AUTO: read the Proxmox CA over SSH as root (the user confirms the host key); newer Proxmox does not serve it over HTTP
  local fp kh=$T/kh_pve
  command -v sshpass >/dev/null || apt-get install -y -qq sshpass >/dev/null 2>&1 || true
  fp=$(ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null | ssh-keygen -lf - 2>/dev/null || true)
  [[ -n $fp ]] && command -v sshpass >/dev/null || return 1
  yn "AIOC will read the Proxmox certificate authority from $PVE_H over SSH as root (with the password you typed, not stored).\n\nTrust this SSH host key?\n\n$fp" y || return 1
  ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null >"$kh"
  pve_ssh_root 'cat /etc/pve/pve-root-ca.pem' >"$T/ca.pem" 2>"$T/pamerr" || return 1
  openssl x509 -in "$T/ca.pem" -noout -fingerprint -sha256 >/dev/null 2>&1 || return 1
  install -m 0644 -o root -g pvebridge "$T/ca.pem" "$CONF_DIR/pve-ca.pem"
}
pve_tls_check() {  # does the stored CA verify the certificate that $PVE_H serves?
  local err
  err=$(curl -sS -o /dev/null -m 10 --cacert "$CONF_DIR/pve-ca.pem" "https://$PVE_H:8006/" 2>&1) && return 0
  warn "The Proxmox certificate does not verify for $PVE_H: ${err##*curl: }"
  warn "If the node's IP changed, regenerate its certificate on the Proxmox host: pvecm updatecerts --force"
  return 1
}
pve_root_provision() {  # FULL AUTO: API token of root@pam itself (privsep off: all of root@pam's permissions) and root SSH on the host
  local r secret tid fp kh=$T/kh_pve
  tid="aioc-$(hostname)"; tid=${tid,,}; PVE_H=${PVE_HOSTS%% *}
  PVE_ADMIN_U=$(inp "FULL AUTO: AIOC will create an API token for root@pam in Proxmox (full control).\n\nEnter the Proxmox ROOT login (root@pam). Used once; the password is NOT stored:" "root@pam")
  [[ $PVE_ADMIN_U == root@pam ]] || { warn "FULL AUTO needs the root@pam login (got '$PVE_ADMIN_U')."; pve_clear; return 1; }
  PVE_ADMIN_P=$(pass "Password for $PVE_ADMIN_U:")
  if [[ $PVE_INSECURE != 1 ]]; then   # get a CA first so the password only travels over a verified connection
    [[ -s $CONF_DIR/pve-ca.pem ]] || pve_ca_over_ssh || fetch_ca_http
    if [[ $PVE_INSECURE != 1 ]] && ! pve_tls_check; then tls_fallback; fi
  fi
  pve_tls_init && pve_ticket "$PVE_ADMIN_U" "$PVE_ADMIN_P" || { pve_clear; return 1; }
  pve_call DELETE "/access/users/root@pam/token/$tid" >/dev/null || true   # rotate: the secret is only shown once
  r=$(pve_call POST "/access/users/root@pam/token/$tid" --data-urlencode "privsep=0" || true)
  secret=$(jq -r '.data.value // empty' <<<"$r" 2>/dev/null || true)
  [[ -n $secret ]] || { warn "Could not create the token: $r"; pve_clear; return 1; }
  TOKEN="root@pam!$tid=$secret"
  log "Token created: root@pam!$tid (privilege separation off: all permissions of root@pam; Proxmox still refuses a few root-only operations to API tokens, such as LXC feature flags and the batch execute endpoint)."
  command -v sshpass >/dev/null || apt-get install -y -qq sshpass >/dev/null 2>&1 || true
  if [[ -s $kh ]]; then   # host key already confirmed while reading the CA
    if yn "Also give $(agent_label) root SSH on the Proxmox host $PVE_H?\n\nAIOC installs this CT's key for root there (using the password you typed, not stored)." y; then
      pve_install_key root "$kh" || warn "Could not install the SSH key for root@$PVE_H; add it by hand (public key shown at the end)."
    fi
  else
    fp=$(ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null | ssh-keygen -lf - 2>/dev/null || true)
    if [[ -n $fp ]] && command -v sshpass >/dev/null && yn "Also give $(agent_label) root SSH on the Proxmox host $PVE_H?\n\nAIOC installs this CT's key for root there (using the password you typed, not stored).\n\nTrust this host key?\n\n$fp" y; then
      ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null >"$kh"
      pve_install_key root "$kh" || warn "Could not install the SSH key for root@$PVE_H; add it by hand (public key shown at the end)."
    fi
  fi
  pve_clear; save
}
pve_autoprovision() {
  [[ $ENV_MODE != fullauto ]] || { pve_root_provision; return; }
  local uid role priv r secret x tid ps=1 g=$PVE_GROUP
  uid=$(pve_uid); role=$(pve_role); tid=$(pve_tid); (( PVE_GUIDED )) && ps=0
  pve_login "AIOC will now create in Proxmox: user '$uid'$( (( PVE_GUIDED )) && echo ", group '$g'"), an API token and the role '$role' on '$PVE_PATH'.\n\nEnter a Proxmox ADMIN user to do it (e.g. root@pam). Used once; the password is NOT stored:" || return 1
  if [[ $PVE_REALM == pam ]]; then pve_pam_ensure "$uid" || { pve_clear; return 1; }; fi
  log "Creating Proxmox user $uid, role $role and token…"
  pve_call POST /access/users --data-urlencode "userid=$uid" --data-urlencode "comment=AIOC CT $(hostname)" >/dev/null || true   # already exists is fine
  case $role in ClaudeOperator) priv=$PRIV_OP;; ClaudeAdmin) priv=$PRIV_AD;; *) priv="";; esac
  if [[ -n $priv ]]; then pve_call POST /access/roles --data-urlencode "roleid=$role" --data-urlencode "privs=$priv" >/dev/null || true; fi
  if (( PVE_GUIDED )); then
    pve_call POST /access/groups --data-urlencode "groupid=$g" --data-urlencode "comment=AI administrators (AIOC)" >/dev/null || true
    r=$(pve_call PUT "/access/users/$uid" --data-urlencode "groups=$g" --data-urlencode append=1 || true)
    pve_ok <<<"$r" || { r=$(pve_call PUT "/access/users/$uid" --data-urlencode "groups=$g" || true); pve_ok <<<"$r" || { warn "Could not add $uid to group $g: $r"; pve_clear; return 1; }; }
    r=$(pve_call GET /access/acl || true)
    if jq -e --arg g "$g" '[.data[]? | select(.type=="group" and .ugid==$g)] | length == 0' <<<"$r" >/dev/null 2>&1; then
      r=$(pve_call PUT /access/acl --data-urlencode "path=$PVE_PATH" --data-urlencode "groups=$g" --data-urlencode "roles=$role" --data-urlencode propagate=1 || true)
      pve_ok <<<"$r" || { warn "Could not set the group ACL: $r"; pve_clear; return 1; }
      log "Group $g got role $role on $PVE_PATH."
    else log "Group $g already has permissions: left untouched (edit them in Datacenter > Permissions)."; fi
  fi
  pve_call DELETE "/access/users/$uid/token/$tid" >/dev/null || true      # rotate: the secret is only shown once
  r=$(pve_call POST "/access/users/$uid/token/$tid" --data-urlencode "privsep=$ps" || true)
  secret=$(jq -r '.data.value // empty' <<<"$r" 2>/dev/null || true)
  [[ -n $secret ]] || { warn "Could not create the token: $r"; pve_clear; return 1; }
  if (( ! PVE_GUIDED )); then
    for x in PVEAuditor ClaudeOperator ClaudeAdmin; do   # drop roles from a previous level
      [[ $x == "$role" ]] || pve_call PUT /access/acl --data-urlencode "path=$PVE_PATH" --data-urlencode "tokens=$uid!$tid" --data-urlencode "roles=$x" --data-urlencode delete=1 >/dev/null || true
    done
    r=$(pve_call PUT /access/acl --data-urlencode "path=$PVE_PATH" --data-urlencode "tokens=$uid!$tid" --data-urlencode "roles=$role" --data-urlencode propagate=1 || true)
    pve_ok <<<"$r" || { warn "Could not set the ACL on $PVE_PATH: $r"; pve_clear; return 1; }
  fi
  TOKEN="$uid!$tid=$secret"
  pve_clear; save
  log "Token created: $uid!$tid$( (( PVE_GUIDED )) && echo " (inherits group $g)" || echo " (role $role on $PVE_PATH)")."
  (( ! PVE_GUIDED )) || log "From now on AIOC uses only this token: root is no longer needed. Fine-tune the permissions of group $g in Datacenter > Permissions."
}
pve_revoke() {
  [[ ${PVE_LEVEL:-none} != none && ( -s $CONF_DIR/pve-ca.pem || $PVE_INSECURE == 1 ) ]] || { warn "No Proxmox access configured here; nothing to revoke in Proxmox."; return 0; }
  [[ $PVE_AUTH != password ]] || { log "Proxmox login '$PVE_USER' was created by you: nothing deleted in Proxmox (remove it there if you no longer need it)."; return 0; }
  local uid r tid n name root=0 tok; uid=$(pve_uid); tid=$(pve_tid); name=${uid%@*}
  tok=$(. "$CONF_DIR/bridge.env" 2>/dev/null; echo "${PVE_TOKEN:-}")
  if [[ $tok == root@pam!*=* ]]; then root=1; uid=root@pam; tid=${tok#*!}; tid=${tid%%=*}; name=root; fi   # FULL AUTO token: never delete root itself
  yn "Revoke in Proxmox: delete this CT's token '$uid!$tid' (and the user if it has no other tokens)?\n\nNeeds a Proxmox admin login; the password is not stored." y || return 0
  pve_login || { warn "Not revoked. Remove it manually: pveum user token remove $uid $tid"; return 0; }
  r=$(pve_call DELETE "/access/users/$uid/token/$tid" || true)
  if pve_ok <<<"$r"; then log "Token $uid!$tid deleted."; else warn "Could not delete the token: $r"; fi
  if [[ $PVE_REALM == pam && $PVE_ADMIN_U == root@pam ]] && command -v sshpass >/dev/null && ssh-keyscan -T 5 -t ed25519 "$PVE_H" 2>/dev/null >"$T/kh_pve" && [[ -s $T/kh_pve ]]; then
    pve_ssh_root "sed -i '/ aioc@$(hostname)\$/d' \$(getent passwd $name | cut -d: -f6)/.ssh/authorized_keys" 2>/dev/null && log "This CT's SSH key removed from $name@$PVE_H." || true
  fi
  r=$(pve_call GET "/access/users/$uid/token" || true)
  n=$(jq -r '.data | length' <<<"$r" 2>/dev/null || echo 1)
  if (( root )); then log "root@pam is a system account: only the token was revoked (user and Linux account kept)."
  elif [[ $n == 0 ]]; then
    if yn "No other tokens use '$uid'. Delete the Proxmox user too?\n\n(The group $PVE_GROUP and its permissions are kept.)" y; then
      r=$(pve_call DELETE "/access/users/$uid" || true)
      if pve_ok <<<"$r"; then log "Proxmox user $uid deleted."; else warn "Could not delete $uid: $r"; fi
      if [[ $PVE_REALM == pam && $PVE_ADMIN_U == root@pam ]] && command -v sshpass >/dev/null && yn "Also delete the Linux account '$name' (and its home) on the Proxmox host?" n; then
        pve_ssh_root "userdel -r $name" 2>/dev/null && log "Linux account deleted." || warn "Could not delete it: run on the host: userdel -r $name"
      elif [[ $PVE_REALM == pam ]]; then warn "The Linux account remains on the Proxmox host: userdel -r $name"; fi
    fi
  else log "User $uid still has other tokens: kept."; fi
  pve_clear
}
do_reconfigure() {
  need_installed; preflight
  local c
  while :; do
    c=$(menu "Reconfigure — environment: $ENV_MODE · Proxmox: $PVE_LEVEL · linking: $LINK_MODE" apply \
      ai "AI provider: $(provider_name)" local "Local AI (Ollama / LM Studio): $LOCAL_AI" env "Environment: sandbox / full" pve "Proxmox access (and token)" ssh "SSH into your network" sec "Security options" \
      link "Linking mode (other account: 'relink')" apply "APPLY and exit" quit "Exit without applying")
    case $c in ai) choose_provider;; local) sec_local;; env) sec_env;; pve) sec_pve;; ssh) sec_ssh;; sec) sec_menu;; link) sec_link;; apply) break;; quit) exit 0;; esac
  done
  vault_ask_pass
  yn "This will be applied:\n\n$(summary)\n\nConfirm?" y || cancel
  save; apply_all
  log "Reconfigured. If you changed the linking mode, run: aioc link"
}
do_status() {
  need_installed
  if [[ $AI_PROVIDER == master ]]; then echo "Vault master (no AI agent) · web: $(vault_url)"; do_vault status; return; fi
  echo "Bypass=$([[ $BYPASS == 1 ]] && echo ACTIVE || echo off) Environment=$ENV_MODE Proxmox=$PVE_LEVEL Linking=$LINK_MODE Lockdown=$LOCKDOWN · service: $(systemctl is-active aioc 2>/dev/null || true)"
  echo "AI provider: $(provider_name) (only one agent runs at a time)"
  if [[ $AI_PROVIDER == antigravity ]]; then echo -n "Internet (antigravity.google): "; curl -sS -m 6 -o /dev/null -w '%{http_code}\n' https://antigravity.google || echo FAILED
  else echo -n "Internet (api.anthropic.com): "; curl -sS -m 6 -o /dev/null -w '%{http_code}\n' https://api.anthropic.com || echo FAILED; fi
  echo -n "Private-range probe 172.31.255.254:80 (should be blocked if your firewall restricts it): "
  if timeout 4 bash -c '</dev/tcp/172.31.255.254/80' 2>/dev/null; then echo "reachable"; else echo "not reachable"; fi
  if [[ $PVE_LEVEL != none ]]; then echo -n "Proxmox API: "; su - $AU -c 'pve-api GET /version' | tail -n 2 | tr '\n' ' '; echo; fi
  if [[ $LOCAL_AI != none ]]; then echo -n "Local AI: "; su - $AU -c 'local-ai test' 2>&1 | tail -n 1; fi
  echo "Autostart on boot: $(systemctl is-enabled aioc 2>/dev/null || echo 'NOT enabled (run: aioc start)') · restarts automatically if it stops"
  [[ $AI_PROVIDER != antigravity ]] || echo "Starts at boot without anyone logged in (linger): $([[ -e /var/lib/systemd/linger/$AU ]] && echo yes || echo 'NO: run loginctl enable-linger $AU')"
  if (( SEC_VAULT )); then
    echo -n "Credential vault: service $(systemctl is-active vaultd 2>/dev/null || true) · "; "$VAULT_BIN" status 2>/dev/null | head -1 || echo "not reachable"
    if "$VAULT_BIN" status 2>/dev/null | grep -q -E "LOCKED|BLOQUEADA"; then echo "  (locked: the agent keeps working; unlock it at $(vault_url) or enable 'aioc vault auto on')"; fi
  fi
  echo "Last API calls:"; tail -n 5 /var/log/aioc/audit.log 2>/dev/null || echo "(no records)"
}
do_lockdown() {
  need_installed
  systemctl stop aioc >/dev/null 2>&1 || true
  if [[ -f $CONF_DIR/bridge.env ]]; then mv "$CONF_DIR/bridge.env" "$CONF_DIR/bridge.env.locked"; fi
  ( umask 077; printf 'ENV_MODE=sandbox\nAI_PROVIDER='"$AI_PROVIDER"'\nPVE_LEVEL=none\nMEMORY=0\nNETMODE=external\nALLOW_HOSTS=""\nPVE_HOSTS=""\nPVE_TOKEN=""\nPVE_PASS=""\nAUDIT=1\nASK=1\nNOBYPASS=1\nLOCKRULES=1\nSSH_KEYS=no\n' >"$CONF_DIR/bridge.env" )
  chown pvebridge:pvebridge "$CONF_DIR/bridge.env"; /usr/local/lib/aioc/gen-settings.sh
  BYPASS=0; systemctl stop claude-bypass-off.timer >/dev/null 2>&1 || true
  LOCKDOWN=1; save; apply_sudo
  log "LOCKDOWN: service stopped and token removed from the CT. Also revoke the token in Proxmox and/or cut the CT network from the firewall."
}
do_unlock() {
  need_installed
  [[ -f $CONF_DIR/bridge.env.locked ]] || die "No saved state"
  mv -f "$CONF_DIR/bridge.env.locked" "$CONF_DIR/bridge.env"
  LOCKDOWN=0; BYPASS=0; save; keep_token; write_env; write_unit; apply_sudo
  [[ $LINK_MODE == manual ]] || systemctl start aioc
  log "Lockdown disabled."
}
restart_if_enabled() { if [[ $LINK_MODE != manual && $(systemctl is-enabled aioc 2>/dev/null || true) == enabled ]]; then systemctl restart aioc; fi; }
keep_token() { TOKEN=""; PASSW=""; if [[ -f $CONF_DIR/bridge.env ]]; then TOKEN=$(. "$CONF_DIR/bridge.env"; echo "${PVE_TOKEN:-}"); PASSW=$(. "$CONF_DIR/bridge.env"; echo "${PVE_PASS:-}"); fi; }
do_bypass() {
  [[ $EUID -eq 0 ]] || die "Run as root inside the container"
  [[ -f $CONF ]] || die "Not installed"; load
  [[ $AI_PROVIDER != antigravity ]] || die "Bypass mode is only available with Claude Code (Antigravity has no managed permission modes)"
  case ${1:-status} in
    on)
      [[ $LOCKDOWN != 1 ]] || die "Lockdown is active: run unlock first"
      [[ -t 0 ]] || die "An interactive terminal is required"
      local min=${2:-60}
      [[ $min =~ ^[0-9]+$ && $min -ge 1 && $min -le 1440 ]] || die "Minutes: 1-1440"
      command -v whiptail >/dev/null || preflight
      yn "BYPASS: Claude will run EVERYTHING without asking for $min min, then it turns itself off.\n\nUse it with a restrictive firewall and a recent snapshot.\nThe service will restart (you will need to reconnect the session).\n\nEnable?" n || cancel
      BYPASS=1; save; keep_token; write_env; write_unit; restart_if_enabled
      systemctl stop claude-bypass-off.timer >/dev/null 2>&1 || true
      systemd-run --quiet --unit=claude-bypass-off --on-active="${min}m" "$(readlink -f "$0")" bypass off
      log "Bypass ACTIVE for $min min. Disable earlier with: aioc bypass off";;
    off)
      BYPASS=0; save; keep_token; write_env; write_unit; restart_if_enabled
      systemctl stop claude-bypass-off.timer >/dev/null 2>&1 || true
      log "Bypass disabled.";;
    status) echo "Bypass: $([[ $BYPASS == 1 ]] && echo ACTIVE || echo disabled) · forbidden by default: $SEC_NOBYPASS"
            systemctl list-timers claude-bypass-off.timer --no-pager 2>/dev/null | sed -n '1,3p';;
    *) die "Usage: aioc bypass on [minutes] | off | status";;
  esac
}
do_sshadd() {  # aioc ssh-add NEWUSER@HOST [--admin USER] [--no-sudo] --password-stdin   (admin password on stdin; used once, never stored)
  [[ $EUID -eq 0 ]] || die "Run as root: sudo aioc ssh-add ..."
  need_installed; keep_token   # setup_ssh may rewrite bridge.env: it must keep the current Proxmox token
  local t=${1:-} adm=root sd=1 pw="" got=0
  [[ $t =~ ^[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9._:-]+$ ]] || die "Usage: aioc ssh-add NEWUSER@HOST [--admin ADMINUSER] [--no-sudo] --password-stdin   (reads the admin password from stdin)"
  shift
  while (( $# )); do
    case $1 in
      --admin) [[ -n ${2:-} ]] || die "--admin needs a user name"; adm=$2; shift 2;;
      --no-sudo) sd=0; shift;;
      --password-stdin) IFS= read -r pw || true; got=1; shift;;
      *) die "Unknown option: $1";;
    esac
  done
  [[ $adm =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,31}$ ]] || die "Invalid admin user name"
  (( got )) && [[ -n $pw ]] || die "Give the admin password of $adm on stdin with --password-stdin (used once, never stored)"
  command -v sshpass >/dev/null || apt-get install -y -qq sshpass >/dev/null
  SSH_KEYS=yes; [[ " $SSH_TARGETS " == *" $t "* ]] || SSH_TARGETS="${SSH_TARGETS:+$SSH_TARGETS }$t"
  SSH_ADM[$t]=$adm; SSH_APW[$t]=$pw; SSH_SUDO[$t]=$sd
  yn() { return 0; }   # no screen here: the host key is pinned on first contact
  setup_ssh
  pw=""
  if su - $AU -c "ssh -o BatchMode=yes -o ConnectTimeout=8 '$t' true" >/dev/null 2>&1; then
    save; keep_token; write_env
    if [[ -f $AH/memory/MEMORY.md ]]; then
      grep -q '^## SSH targets' $AH/memory/MEMORY.md || printf '\n## SSH targets\n' >>$AH/memory/MEMORY.md
      echo "- $t (added $(date +%F) with aioc ssh-add; key login, no password stored)" >>$AH/memory/MEMORY.md
      chown $AU:$AU $AH/memory/MEMORY.md
    fi
    log "SSH target $t is ready and saved."
  else
    die "Could not set up $t (see above)"
  fi
}
migrate_legacy_agent() {   # installs made before every agent had its own account ran Antigravity as 'claude': rename it to 'agy' (same uid, files and Google login are kept)
  [[ $AI_PROVIDER == antigravity ]] && id claude &>/dev/null && ! id agy &>/dev/null && [[ -x /home/claude/.local/bin/agy ]] || return 0
  log "Moving Antigravity to its own account 'agy' (same uid; your files and login are kept)…"
  systemctl stop aioc >/dev/null 2>&1 || true
  runuser -u claude -- env HOME=/home/claude XDG_RUNTIME_DIR=/run/user/$(id -u claude) /home/claude/.local/bin/agy remote-control stop >/dev/null 2>&1 || true
  loginctl disable-linger claude >/dev/null 2>&1 || true
  loginctl terminate-user claude >/dev/null 2>&1 || true
  sleep 2; pkill -u claude >/dev/null 2>&1 || true; sleep 1
  usermod -l agy -d /home/agy -m claude && groupmod -n agy claude
  grep -rIl '/home/claude' /home/agy/.config /home/agy/.gemini /home/agy/memory /home/agy/.bashrc /home/agy/.profile 2>/dev/null | xargs -r sed -i 's#/home/claude#/home/agy#g'
  rm -f /usr/local/bin/claude /usr/local/bin/agy /etc/sudoers.d/claude-full
  AU=agy; AH=/home/agy; AGENT_HOME=/home/agy/.local/bin
  if [[ -f /etc/vault/config.json ]]; then jq '.socket_group="agy" | .agent_user="agy"' /etc/vault/config.json >"$T/vcfg" && cat "$T/vcfg" >/etc/vault/config.json; systemctl restart vaultd >/dev/null 2>&1 || true; fi
  ok "Account renamed: claude -> agy"
}
do_refresh() {
  need_installed
  if [[ $AI_PROVIDER == master ]]; then setup_vault; log "Vault re-applied."; return; fi
   migrate_legacy_agent; ensure_agent_user; keep_token; write_scripts; write_local; write_env; apply_sudo; write_memory; setup_vault; write_unit; restart_if_enabled
  log "Scripts and configuration re-applied (your settings and memory are untouched)."
}
do_update() {
  [[ -f /opt/aioc/install.sh ]] || die "Not installed from the repo (missing /opt/aioc/install.sh)"
  bash /opt/aioc/install.sh --pull
  exec "$(readlink -f "$0")" refresh
}
do_backup() {
  need_installed
  local out=${1:-/root/aioc-backup-$(date +%F).tgz}
  local extra=""; [[ -f /var/lib/vault/vault.enc ]] && extra="var/lib/vault/vault.enc"   # encrypted: useless without the passphrase; the agent-unlock key is NOT included
  ( umask 077; tar -czf "$out" -C / --ignore-failed-read ${AH#/}/memory ${AH#/}/work $extra 2>/dev/null ) || true
  chmod 600 "$out"
  log "Backup written to $out (memory + workspace${extra:+ + encrypted vault}; no token or login). Copy it out of the CT, e.g.: pct pull <CTID> $out ./"
}
do_restore() {
  [[ -n ${1:-} && -f $1 ]] || die "Usage: aioc restore <backup.tgz>"
  need_installed
  yn "Restore memory and workspace from $1? Existing files with the same name are overwritten." y || cancel
  tar -xzf "$1" -C / ${AH#/}/memory ${AH#/}/work
  if tar -tzf "$1" var/lib/vault/vault.enc >/dev/null 2>&1; then
    if [[ ! -f /var/lib/vault/vault.enc ]]; then
      install -d -m 700 -o vault -g vault /var/lib/vault 2>/dev/null || install -d -m 700 /var/lib/vault
      tar -xzf "$1" -C / var/lib/vault/vault.enc; chown -R vault:vault /var/lib/vault 2>/dev/null || true
      log "Encrypted vault restored: unlock it with your master passphrase (agent unlock must be enabled again: 'aioc vault auto on')."
    else warn "A vault already exists here: the one in the backup was not restored."; fi
  fi
  chown -R $AU:$AU $AH/memory $AH/work
  log "Restored. Settings are not part of the backup: use 'aioc reconfigure' and 'aioc link' on this container."
}
do_memory() {
  need_installed; [[ -d $AH/memory ]] || die "Memory is disabled (reconfigure > sec)"
  ${EDITOR:-nano} $AH/memory/INSTRUCTIONS.md
  chown $AU:$AU $AH/memory/*.md
}
do_uninstall() {
  need_installed
  if [[ $PVE_LEVEL != none ]]; then pve_revoke; fi
  yn "This removes the service, users claude/pvebridge, the AI agent(s) (Claude Code / Antigravity), configuration AND the memory ($AH/memory). Back it up first if you want it. Continue?" n || cancel
  systemctl disable --now aioc >/dev/null 2>&1 || true
  if systemctl cat vaultd >/dev/null 2>&1; then
    systemctl disable --now vaultd >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/vaultd.service /usr/local/bin/vault /usr/local/bin/vault-mcp /etc/tmpfiles.d/vault-key.conf; rm -rf /opt/vault /etc/vault
    if yn "Also delete the credential vault data (/var/lib/vault)? Without it the stored secrets are lost for good." n; then rm -rf /var/lib/vault; else warn "Vault data kept in /var/lib/vault (encrypted)."; fi
  fi
  [[ ! -x $AGY_BIN ]] || agy_run agy remote-control stop >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aioc.service /etc/sudoers.d/aioc /etc/sudoers.d/claude-full /usr/local/bin/pve-api /usr/local/bin/local-ai /usr/local/bin/claude /usr/local/bin/agy
  rm -rf /usr/local/lib/aioc /etc/claude /etc/claude-code "$CONF_DIR" /var/log/aioc /var/lib/aioc
  userdel -r claude >/dev/null 2>&1 || true; userdel -r agy >/dev/null 2>&1 || true; userdel -r pvebridge >/dev/null 2>&1 || true
  systemctl daemon-reload
  log "Uninstalled. Remove the session at claude.ai (Settings > Claude Code) or antigravity.google.com. If the Proxmox user was not deleted: pveum user delete $(pve_uid)"
}

if [[ -f $CONF ]] && grep -q '^AI_PROVIDER=master' "$CONF" 2>/dev/null; then
  case ${1:-} in status|update|refresh|backup|vault|uninstall) ;; *) die "This container is a vault master (no AI agent). Available: aioc status | update | backup | vault | uninstall";; esac
fi
case "${1:-install}" in
  install) do_install;; reconfigure) do_reconfigure;; link) do_link;; relink) do_relink;;
  status) do_status;; lockdown) do_lockdown;; unlock) do_unlock;; pve-cmds) do_pvecmds;; pve-revoke) need_installed; pve_revoke;; start|stop|restart|logs) do_service "$1";; vault) shift; do_vault "$@";; memory) do_memory;; backup) shift; do_backup "$@";; restore) shift; do_restore "$@";; refresh) do_refresh;; ssh-add) shift; do_sshadd "$@";; update) do_update;; bypass) shift; do_bypass "$@";; uninstall) do_uninstall;;
  *) sed -n '2,4p' "$0"; exit 1;;
esac
