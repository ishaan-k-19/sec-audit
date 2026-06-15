# Infrastructure & Deployment Hardening

## 1. Nginx

```nginx
# TLS
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
# Headers (if not set by the app)
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
server_tokens off;
# Request hygiene
client_max_body_size 10m;          # match app upload limit
client_body_timeout 12; client_header_timeout 12;
# Rate limiting — see api-security.md §3 for zones
```
Checks: HTTP→HTTPS redirect on all hosts; default server block returns 444 (blocks host-header scanning); no `autoindex on`; proxy passes set `X-Forwarded-For`/`X-Forwarded-Proto` and the app trusts only this proxy; dotfiles blocked (`location ~ /\. { deny all; }`); cert auto-renewal working (`certbot renew --dry-run`).

## 2. Node / PM2

- Apps run as an unprivileged user, never root. PM2 itself not under root.
- `NODE_ENV=production` (affects Express error output and dep installs).
- PM2: `max_memory_restart` set; crash-loop alerts (a loop can be an attack symptom — you've seen this); logs rotated (`pm2-logrotate`) and not world-readable if they contain request data.
- Env via PM2 `ecosystem.config.js` or `.env` with `chmod 600`, owned by the app user. Ecosystem file with secrets must be gitignored.
- Ports: Node apps bind 127.0.0.1, not 0.0.0.0 — only Nginx is public. `ss -tlnp` to verify nothing unexpected listens publicly.

## 3. VPS baseline (Ubuntu)

- **SSH:** key-only (`PasswordAuthentication no`), `PermitRootLogin no`, optionally non-default port (noise reduction, not security). Keep one tested session open when changing sshd_config (lockout lesson).
- **Firewall:** ufw default deny incoming; allow 22, 80, 443 only. DB ports never public.
- **fail2ban:** enabled for sshd; optionally an nginx jail for repeated 4xx scanners.
- **Updates:** `unattended-upgrades` for security patches; kernel CVE patches applied (livepatch or scheduled reboots).
- **Audit:** `last`/`lastb` for login attempts; unfamiliar users in `/etc/passwd` with shells; unexpected cron entries (`crontab -l` for each user, `/etc/cron.*`); unexpected processes at 100% CPU (cryptominers — distinguishable from CPU steal, which is the host's fault).
- Time sync on (token/OTP validation depends on it).

## 4. Docker

- `USER node` / non-root user in the final stage; running as root in container → Medium-High.
- No secrets in image layers: no `ENV API_KEY=...` in Dockerfile, no COPYing `.env` (use runtime env / secrets). `docker history` reveals layer secrets forever.
- `.dockerignore` excludes `.env`, `.git`, `node_modules`, dumps.
- Don't mount the Docker socket into containers; don't use `--privileged`.
- Networks: internal services on a user-defined network; publish only the ports that must be public, and bind to 127.0.0.1 if Nginx fronts them (`-p 127.0.0.1:3000:3000`).
- Resource limits (`--memory`, `--cpus`) to contain a compromised/runaway container.

## 5. CI/CD (GitHub Actions)

- Secrets via GitHub Secrets, never echoed; beware `pull_request_target` with checkout of PR code (secret exfiltration class) — use plain `pull_request` for untrusted PRs.
- Pin third-party actions to a commit SHA, not a tag (tags are mutable — supply chain).
- Least-privilege `permissions:` block per workflow (`contents: read` default).
- Deploy keys: per-repo, not personal SSH keys; scoped tokens over classic PATs.

## 6. WordPress hardening (client sites)

- Updates: core/plugins/themes auto-update or scheduled; remove unused plugins/themes.
- `wp-config.php`: salts set, `DISALLOW_FILE_EDIT true`, DB prefix non-default, file perms (config 600/640).
- Block `xmlrpc.php` unless needed (brute-force amplifier); rate limit `wp-login.php`; consider 2FA plugin for admins.
- DB user least-privilege; backups offsite; after a URL/db migration, confirm no leftover dev URLs leak staging hosts.

## 7. DNS & domain

- No dangling DNS: CNAMEs/A records pointing at deprovisioned services (subdomain takeover).
- SPF/DKIM/DMARC on sending domains (email spoofing protection — matters for 10DLC/SMS-adjacent sender reputation too).
- CAA record limiting which CAs can issue certs (nice-to-have, Info).

## 8. Monitoring & response basics

- Uptime + anomaly alerting (error-rate spikes, traffic spikes, disk filling from logs).
- Know the rotation path for every secret (DB password, JWT secret, API keys) BEFORE an incident; document it.
- Off-server log copy (an attacker who roots the box edits local logs).
