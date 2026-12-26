# Nginx Proxy Guard

English | [한국어](./README_KO.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./NPG_banner_dark.png">
  <img src="./NPG_banner.png" alt="Nginx Proxy Guard" width="420">
</picture>

[![Version](https://img.shields.io/github/v/release/svrforum/NginxProxyGuard?label=version)](https://github.com/svrforum/NginxProxyGuard/releases)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/svrforum/nginxproxyguard-api?label=docker%20pulls)](https://hub.docker.com/u/svrforum)

A reverse proxy built on nginx that you manage in the browser. Use it to put a domain and HTTPS in front of the things you run at home, and to keep attacks out.

When you save, it writes the nginx config, checks it with `nginx -t` and then applies it. If the check fails, the config you had stays.

[Website](https://nginxproxyguard.com/en) · [Docs](https://nginxproxyguard.com/en/docs) · [Releases](https://github.com/svrforum/NginxProxyGuard/releases) · [Sponsor](https://github.com/sponsors/svrforum)

![Dashboard](./docs/images/dashboard.en.png)

## What it does

- Enter a domain and the address of a service, and the site is open. Docker containers can be picked from a list.
- Gets Let's Encrypt certificates and renews them. If that fails, it says why, and the site stays open over HTTP meanwhile. Wildcard certificates work through Cloudflare, Route 53, DuckDNS, Dynu, IONOS and OVHcloud.
- Each site has a protection level: Off, Minimal, Normal or Strong. Underneath are ModSecurity and the OWASP CRS. On a new install the WAF only logs. You look at what it would have stopped, then turn blocking on.
- When somebody cannot get in, the code from the block page or their IP shows which setting stopped them, and you can undo it there.
- Blocks countries, cloud providers and bots, and limits request rates. Fail2ban is included, and you can subscribe to public blocklists. It can show a CAPTCHA instead of blocking.
- Restricts access by IP or password, or puts an Authelia or Authentik login in front.
- Forwards TCP and UDP too, for game servers or MQTT.
- Stores access logs compressed and searches them by block reason or country.
- Tells you through Discord, Telegram or a webhook when a site goes down or a renewal fails.
- Also: DDNS, Cloudflare Tunnel, scheduled backups, accounts with roles, two-factor sign-in, SSO, API tokens.

![What is on for each site](./docs/images/protection.en.png)

![Requests that would have been blocked](./docs/images/would-be-blocked.en.png)

Coming from 2.x and missing a menu? See [what moved in v3.0](https://nginxproxyguard.com/en/docs/moving-to-v3).

## Install

You need a Linux server (amd64 or arm64) with Docker 24 or later and Docker Compose v2. A Raspberry Pi 4 or 5 will do. Ports 80, 443 and 81 have to be free.

```bash
mkdir -p ~/nginx-proxy-guard && cd ~/nginx-proxy-guard
wget https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/docker-compose.yml
wget -O .env https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/env.example

# random values for the database password and the secret
sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" .env

docker compose up -d
```

Open `https://your-server:81` and sign in with `admin` / `admin`. Nothing else works until you change the password. The new one needs at least 10 characters, with upper and lower case, a digit and a special character.

Do not open port 81 to the internet. Keep it on your own network or behind a VPN.

Country blocking needs a [MaxMind license key](https://www.maxmind.com/en/geolite2/signup), which is free. You can enter it in the panel later.

## Update

```bash
docker compose pull
docker compose up -d
```

The database is upgraded on start. Pulling new images leaves your `docker-compose.yml` as it was, though. For options that live in that file, such as ports and request limits, compare it with [the current one](./docker-compose.yml).

## Lost password

With shell access to the server you can reset it from the command line.

```bash
# with a single admin: makes a new password for that account and prints it
docker compose exec api ./server reset-password

# pick an account, or choose the password yourself
docker compose exec api ./server reset-password --username alice
docker compose exec api ./server reset-password --username alice --password 'S3cure-Pwd!'

# lost the two-factor device
docker compose exec api ./server reset-password --clear-2fa
```

This signs the account out everywhere. Sign in and change the password again under **Account settings**.

## Coming from Nginx Proxy Manager

[npm-to-npg](https://github.com/Aerya/npm-to-npg) copies your NPM hosts into NPG. It is written and maintained by somebody else; its README says what it copies and what it skips.

## API

Everything the panel does is available through the REST API. Create a token under **Settings → API tokens** and send it as `Authorization: Bearer ng_...`. The API reference (Swagger) is at `https://your-server:81/api/docs`.

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_PASSWORD` | PostgreSQL password | (required) |
| `JWT_SECRET` | Set it to a random value (`openssl rand -hex 32`) | placeholder in `docker-compose.yml` |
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

## Built with

nginx 1.30.9, ModSecurity 3.0.19, OWASP CRS 4.26.0, TimescaleDB (PostgreSQL 17) and Valkey 9. The API is written in Go, the panel in React. Valkey is optional.

## Questions and support

Report bugs and ask for features in the [issues](https://github.com/svrforum/nginxproxyguard/issues), and ask questions in the [discussions](https://github.com/svrforum/nginxproxyguard/discussions). Please do not report security problems in a public issue; see [SECURITY.md](./SECURITY.md).

You can support the project through [GitHub Sponsors](https://github.com/sponsors/svrforum) or [Buy Me a Coffee](https://buymeacoffee.com/svrforum).

## License

[MIT](LICENSE)
