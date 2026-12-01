# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability") on this repository.

Include: what you found, how to reproduce it, the version/commit, and the impact. You'll get an acknowledgement as soon as possible; this is a community project maintained on a best-effort basis.

## Scope

In scope: the scripts in this repository (`install.sh`, `aioc.sh`), the files they generate (managed Claude Code settings, `pve-api`, systemd unit, firewall rules) and the documented security model in [docs/SECURITY.md](docs/SECURITY.md).

Out of scope: vulnerabilities in Proxmox VE, Claude Code or Claude itself (report those to their vendors), and misconfigurations that the documentation warns about (for example, the `full` environment being root inside the container).

## Supported versions

Only the latest release/`main`.
