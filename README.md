<div align="center">

# Nginx Proxy Guard

### Make Your Nginx Smarter & Safer

**English** | [한국어](./README_KO.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./NPG_banner_dark.png">
  <img src="./NPG_banner.png" alt="Nginx Proxy Guard" width="520">
</picture>

[![Version](https://img.shields.io/github/v/release/svrforum/NginxProxyGuard?style=for-the-badge&color=brightgreen&label=Version)](https://github.com/svrforum/NginxProxyGuard/releases)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/svrforum/NginxProxyGuard?style=for-the-badge&logo=github&color=gold)](https://github.com/svrforum/NginxProxyGuard/stargazers)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://hub.docker.com/u/svrforum)

[![Nginx](https://img.shields.io/badge/Nginx-1.30.9-009639?style=for-the-badge&logo=nginx&logoColor=white)](https://nginx.org/)
[![ModSecurity](https://img.shields.io/badge/ModSecurity-v3.0.19-red?style=for-the-badge)](https://modsecurity.org/)
[![OWASP CRS](https://img.shields.io/badge/OWASP_CRS-v4.26.0-orange?style=for-the-badge)](https://coreruleset.org/)
[![HTTP/3](https://img.shields.io/badge/HTTP/3-QUIC-blue?style=for-the-badge)]()

<p align="center">
  <strong>A secure and fast solution to manage proxy hosts, SSL certificates,<br/>and security rules through an intuitive web UI</strong>
</p>

<p align="center">
  <a href="https://nginxproxyguard.com">🌐 Website</a> •
  <a href="https://nginxproxyguard.com/en/docs">📖 Docs</a> •
  <a href="#-key-features">✨ Features</a> •
  <a href="#-quick-start">🚀 Quick Start</a> •
  <a href="#-tech-stack">🛠 Tech Stack</a> •
  <a href="#-api-documentation">📚 API</a>
</p>

<p align="center">
  <em>Love this project? Your sponsorship keeps it going ↓</em><br/>
  <a href="https://github.com/sponsors/svrforum" target="_blank"><img src="https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor Nginx Proxy Guard on GitHub Sponsors"></a>
  <a href="https://buymeacoffee.com/svrforum" target="_blank"><img src="https://img.shields.io/badge/%E2%98%95%20Buy%20Me%20a%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>
</p>

---

</div>

## ✨ Key Features

nginx, managed from a web UI, with the security parts already built in. A change is written to the nginx config, checked with `nginx -t` and then applied; if the check fails, the previous config stays.

![Proxy host list](./docs/images/proxy-hosts.en.png)

### 🌱 Add a site with a domain and an address
- Enter a domain and the address of your service, or pick a Docker container. That is all it takes.
- NPG gets the Let's Encrypt certificate and renews it. When it cannot, it says what is in the way and keeps trying; the site is reachable over HTTP meanwhile.
- Wildcard certificates through the DNS of **Cloudflare**, **AWS Route 53**, **DuckDNS**, **Dynu**, **IONOS** or **OVHcloud**, and certificates of your own.
- HTTP/2, HTTP/3, WebSocket, caching, load balancing, redirects, maintenance pages, and TCP/UDP forwarding for what is not a website.

### 🛡️ One protection level per site
- **Off, Minimal, Normal or Strong** sets exploit blocking and the WAF (ModSecurity v3 with the OWASP Core Rule Set). Sensitivity and score can still be set by hand.
- One table shows what is on for each site. Change many sites at once, and change them back.
- **See it before you block it**: on a new install the WAF only logs. It lists what would have been blocked, requests that look normal first; allow those with a button, then turn blocking on.

![The protection of each host in one table](./docs/images/protection.en.png)

![Requests that would have been blocked](./docs/images/would-be-blocked.en.png)

### 🔎 Find out why somebody was blocked
- The block page shows the visitor a short code. Enter it, their IP or the domain, and you see what stops them and can fix it on the spot.
- Exceptions can be as narrow as one path or one field, and everything that is let past stands in one list.

### 🚧 Keep the rest out
- Countries and cloud providers (MaxMind GeoIP2), more than 80 bad bots and 50 AI crawlers, rate limits, blocked paths and public blocklists. CAPTCHA instead of a block where you want it.
- Automatic IP bans from Fail2ban and the WAF, for unknown domains as well. Your own network can be left out.
- Access lists by IP, range or domain name, with or without a password, and logins through **Authelia**, **Authentik** or your own provider (ForwardAuth).

### 📊 See what is going on
- The dashboard starts with what needs you now: sites that do not answer, certificates about to expire, a failed backup.
- Every request is kept, compressed in **TimescaleDB**, and searched by block reason, country, status or address.
- Alerts on Discord, Telegram or by webhook, at once or as a daily summary.

![Dashboard](./docs/images/dashboard.en.png)

### 🔐 Run it with others, and safely
- Users with roles, two-factor authentication, sign-in through OpenID Connect (Keycloak and others), API tokens with their own permissions, and an audit log.
- Scheduled backups. DDNS for a changing home address (Cloudflare, DuckDNS, Dynu, Infomaniak). **Cloudflare Tunnel** built in for servers without open ports.
- `Ctrl+K` finds every page, host and setting. English and Korean, light and dark, six color themes.

Upgrading from v2.x? [What moved in v3.0](https://nginxproxyguard.com/en/docs/moving-to-v3) has the old and the new names side by side.

---

## 🛠 Tech Stack

**Solid Tech Stack** - Designed with modern technologies, a microservices architecture

| Technology | Purpose |
|------------|---------|
| **Nginx 1.30.9** | High-performance HTTP and stream reverse proxy core with HTTP/3 & QUIC support |
| **TimescaleDB (PostgreSQL 17)** | Time-series-optimized database with automatic log compression |
| **Valkey 9** | Redis-compatible high-speed caching and session management (optional — without it the API caches in its own bounded memory) |
| **Go 1.26 (Echo v4)** | Backend API with efficient resource management and concurrency |
| **React 19 & TypeScript 6** | Type-safe, component-based modern UI (Vite 8 + Tailwind 4) |
| **ModSecurity v3.0.19** | Web Application Firewall with OWASP Core Rule Set v4.26.0 |
| **MaxMind GeoIP2** | Geographic IP database for country-level access control |

---

## 🚀 Quick Start

**Get Started in 1 Minute** - Run Nginx Proxy Guard using Docker Compose

### Prerequisites

- Docker 24.0+ and Docker Compose v2
- A linux/amd64 or linux/arm64 host (Raspberry Pi 4/5 and other ARM64 servers are supported)
- (Optional) [MaxMind License Key](https://www.maxmind.com/en/geolite2/signup) for GeoIP

### Installation

```bash
# 1. Create directory
mkdir -p ~/nginx-proxy-guard && cd ~/nginx-proxy-guard

# 2. Download files
wget https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/docker-compose.yml
wget -O .env https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/env.example

# 3. Auto-generate secure secrets
sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" .env

# 4. Start services
docker compose up -d
```

### Access

| Service | URL |
|---------|-----|
| Admin Panel | https://localhost:81 |
| HTTP Proxy | http://localhost:80 |
| HTTPS Proxy | https://localhost:443 |

**Default Login**: `admin` / `admin` (Change immediately after first login!)

> **Security notes**
> - Since **v2.24.6** the server blocks every protected API until the default credentials are changed (initial-setup gate), so a freshly-installed instance cannot be hijacked via `admin`/`admin`.
> - **Do not expose the Admin Panel (port 81) to the internet.** Keep it on your LAN/VPN, or front it with its own proxy host protected by access lists and 2FA.
> - Found a vulnerability? Please report it privately — see [SECURITY.md](./SECURITY.md).

> **Password Policy (v2.2.0+)**: New passwords must be at least 10 characters with uppercase, lowercase, digit, and special character. Common passwords are blocked.

### Update

```bash
docker compose pull
docker compose up -d
```

### Reset Admin Password

Lost your admin password (or 2FA device)? If you have shell access to the host, recover from the CLI without touching the database directly:

```bash
# Auto-target the sole admin and print a freshly generated random password
docker compose exec api ./server reset-password

# Pick a specific user
docker compose exec api ./server reset-password --username alice

# Set a known password instead of the auto-generated one (≥ 8 chars, ≤ 72 bytes)
docker compose exec api ./server reset-password --username alice --password 'S3cure-Pwd!'

# Also wipe the user's TOTP secret and disable 2FA
docker compose exec api ./server reset-password --clear-2fa
```

Each successful reset:
- writes a fresh bcrypt `password_hash`
- clears the user's failed `login_attempts` (lifts any stale per-IP lockout)
- invalidates every active `auth_session` for that user — they (and any holder of a stolen token) must sign in again
- records a `Password reset via CLI` entry in `system_logs` (`source=audit`)

Sign in with the printed password and change it immediately from **Account Settings** in the UI.

### Upgrading

All versions are fully backward compatible. No manual migration needed — database schema upgrades are applied automatically on startup. Just pull the latest image and recreate the containers.

> **Compose-level options** (port overrides, API/login rate limits, `TRUSTED_PROXY_CIDR`, container log caps, capability drops) only reach installs whose `docker-compose.yml` is refreshed — pulling images alone keeps your old compose file. Compare yours with the current [docker-compose.yml](./docker-compose.yml) after upgrading. See the [latest releases](https://github.com/svrforum/NginxProxyGuard/releases) and [Key Features](#-key-features) for what changed.

### Coming from Nginx Proxy Manager

[npm-to-npg](https://github.com/Aerya/npm-to-npg) is an interactive script that copies hosts from Nginx Proxy Manager into NPG through both APIs. It is a community tool, maintained in its own repository; its README lists what it copies and what it skips.

---

## 📚 API Documentation

Nginx Proxy Guard provides a comprehensive REST API for automation and integration.

### Authentication

All API endpoints require authentication via:
- **Session token**: `Authorization: Bearer <token>` (the `token` field returned by `POST /api/v1/auth/login`, or by `POST /api/v1/auth/verify-2fa` when 2FA is enabled)
- **API Token**: `Authorization: Bearer ng_<api_token>` (for automation)

### Key Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /api/v1/auth/login` | Authenticate and get a session token |
| `GET /api/v1/proxy-hosts` | List all proxy hosts |
| `POST /api/v1/proxy-hosts` | Create new proxy host |
| `GET /api/v1/certificates` | List SSL certificates |
| `POST /api/v1/certificates` | Request new certificate |
| `GET /api/v1/waf/rules` | List WAF rules |
| `POST /api/v1/backups` | Create backup |
| `GET /api/v1/filter-subscriptions` | List blocklist subscriptions |
| `GET /api/v1/dashboard` | Get dashboard stats |

### Swagger UI

The API documentation (Swagger UI) is served at:
```
https://localhost:81/api/docs
```
The raw OpenAPI 3.0 spec is at `https://localhost:81/api/docs/swagger.yaml`.

---

## ⚙️ Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_PASSWORD` | PostgreSQL password | (required) |
| `JWT_SECRET` | Application secret — set it to a random value (`openssl rand -hex 32`) | placeholder in `docker-compose.yml` (change it) |
| `TZ` | Timezone | `UTC` |
| `DB_USER` | PostgreSQL user | `postgres` |
| `DB_NAME` | Database name | `nginx_proxy_guard` |
| `DOCKER_API_VERSION` | Docker API version (for Synology) | auto-detect |
| `UI_PORT` | Admin panel host port | `81` |
| `NGINX_HTTP_PORT` / `NGINX_HTTPS_PORT` | nginx listen ports (host network mode; change when 80/443 are already taken, e.g. Synology DSM) | `80` / `443` |
| `API_HOST_PORT` | Loopback host port nginx uses to reach the API (must not collide with another service) | `9080` |
| `API_RATE_LIMIT_PER_MINUTE` | Per-IP API request budget per minute; `0` = off; counted in Valkey, or in the API's memory without it | `600` |
| `AUTH_RATE_LIMIT_PER_MINUTE` | Separate per-IP budget for the login endpoints; `0` = off; counted like the one above | `100` |
| `REDIS_URL` | Valkey/Redis the API caches in. Set it empty to run without Valkey: caches and rate-limit counters then live in the API process (one API container, as NPG runs) | `redis://valkey:6379/0` |
| `NPG_LOCAL_CACHE_MAX_MB` | Ceiling of that in-process cache, used whenever Valkey is not connected; unset = 1/32 of the API's memory limit (cgroup, `GOMEMLIMIT` or RAM, whichever is smallest) kept within 4–64 MiB; `0` = off | auto |
| `TRUSTED_PROXY_CIDR` | Comma-separated CIDRs the API trusts as `X-Forwarded-For` hops; unset = trust loopback/link-local/private ranges | (unset) |

---

## 📖 More Information

- **Website**: [nginxproxyguard.com](https://nginxproxyguard.com)
- **Documentation**: [nginxproxyguard.com/docs](https://nginxproxyguard.com/en/docs)

---

## ☕ Sponsor

If you find Nginx Proxy Guard useful, consider supporting the project! [GitHub Sponsors](https://github.com/sponsors/svrforum) is the best way to help — it goes directly to development with zero platform fees.

<a href="https://github.com/sponsors/svrforum" target="_blank"><img src="https://img.shields.io/badge/%E2%9D%A4%20Sponsor%20on%20GitHub-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub Sponsors" height="50"></a>
<a href="https://buymeacoffee.com/svrforum" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50"></a>

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 💬 Support

- [Website](https://nginxproxyguard.com) - Documentation and guides
- [GitHub Issues](https://github.com/svrforum/nginxproxyguard/issues) - Bug reports and feature requests
- [Discussions](https://github.com/svrforum/nginxproxyguard/discussions) - Questions and community
- [GitHub Sponsors](https://github.com/sponsors/svrforum) - Support the project (zero fees)
- [Buy Me a Coffee](https://buymeacoffee.com/svrforum) - Support the project

---

<div align="center">
  <sub>© 2025-2026 Nginx Proxy Guard. Powerful, secure, and fast Nginx proxy manager & WAF.</sub>
</div>
