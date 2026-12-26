# Nginx Proxy Guard

[English](./README.md) | 한국어

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./NPG_banner_dark.png">
  <img src="./NPG_banner.png" alt="Nginx Proxy Guard" width="420">
</picture>

[![Version](https://img.shields.io/github/v/release/svrforum/NginxProxyGuard?label=version)](https://github.com/svrforum/NginxProxyGuard/releases)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/svrforum/nginxproxyguard-api?label=docker%20pulls)](https://hub.docker.com/u/svrforum)

nginx를 웹 화면에서 관리하는 리버스 프록시입니다. 집에서 돌리는 서비스에 도메인과 HTTPS를 붙이고, 밖에서 들어오는 공격을 막는 데 씁니다.

화면에서 저장하면 nginx 설정 파일을 만들어 `nginx -t`로 확인한 다음 적용합니다. 문제가 있으면 쓰던 설정을 그대로 둡니다.

[웹사이트](https://nginxproxyguard.com/ko) · [문서](https://nginxproxyguard.com/ko/docs) · [변경 내역](https://github.com/svrforum/NginxProxyGuard/releases) · [후원](https://github.com/sponsors/svrforum)

![대시보드](./docs/images/dashboard.ko.png)

## 되는 것들

- 도메인과 서비스 주소를 넣으면 사이트가 열립니다. Docker 컨테이너는 목록에서 고릅니다.
- Let's Encrypt 인증서를 받고 갱신합니다. 받지 못하면 이유를 알려 주고, 그동안 사이트는 HTTP로 열려 있습니다. 와일드카드 인증서는 Cloudflare, Route 53, DuckDNS, Dynu, IONOS, OVHcloud로 받습니다.
- 사이트마다 보호 수준(끔, 최소, 보통, 강함)을 고릅니다. 안에서는 ModSecurity와 OWASP CRS가 돕니다. 새로 설치하면 WAF는 기록만 하고, 막았다면 무엇이 걸렸을지 본 다음 차단을 켭니다.
- 누가 못 들어온다고 하면 차단 페이지의 문의 코드나 IP로 어느 설정이 막았는지 찾고, 거기서 바로 풉니다.
- 국가와 클라우드, 봇을 막고 요청 수를 제한합니다. Fail2ban도 있고, 공개된 차단 목록도 구독할 수 있습니다. 막는 대신 CAPTCHA를 보여 줄 수도 있습니다.
- IP나 비밀번호로 접근을 제한하거나, Authelia·Authentik 로그인을 앞에 둡니다.
- 게임 서버나 MQTT 같은 TCP/UDP 연결도 전달합니다.
- 접근 로그를 압축해서 저장하고, 막힌 이유나 국가로 찾습니다.
- 사이트가 죽거나 인증서 갱신에 실패하면 Discord, Telegram, 웹훅으로 알립니다.
- DDNS, Cloudflare Tunnel, 예약 백업, 역할별 계정, 2단계 인증, SSO, API 토큰도 있습니다.

![사이트마다 무엇이 켜져 있는지 보는 화면](./docs/images/protection.ko.png)

![막혔을 요청을 보는 화면](./docs/images/would-be-blocked.ko.png)

2.x에서 올렸는데 메뉴가 안 보이면 [v3.0에서 바뀐 곳](https://nginxproxyguard.com/ko/docs/moving-to-v3)을 보세요.

## 설치

Docker 24 이상과 Docker Compose v2가 깔린 리눅스 서버(amd64, arm64)가 필요합니다. 라즈베리 파이 4·5에서도 돌아갑니다. 80, 443, 81번 포트가 비어 있어야 합니다.

```bash
mkdir -p ~/nginx-proxy-guard && cd ~/nginx-proxy-guard
wget https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/docker-compose.yml
wget -O .env https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/env.example

# 비밀번호와 비밀 키를 무작위 값으로 바꿉니다
sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" .env

docker compose up -d
```

브라우저에서 `https://서버주소:81`을 열고 `admin` / `admin`으로 로그인합니다. 비밀번호를 바꿔야 다른 기능을 쓸 수 있습니다. 새 비밀번호는 10자 이상이고 대문자, 소문자, 숫자, 특수문자가 모두 들어가야 합니다.

81번 포트는 인터넷에 열지 마세요. 내부 네트워크나 VPN에서만 접속하게 두는 게 좋습니다.

국가 차단에는 [MaxMind 라이선스 키](https://www.maxmind.com/en/geolite2/signup)(무료)가 필요합니다. 설치한 뒤에 화면에서 넣으면 됩니다.

## 업데이트

```bash
docker compose pull
docker compose up -d
```

데이터베이스는 시작할 때 알아서 올라갑니다. 다만 이미지만 새로 받으면 `docker-compose.yml`은 예전 파일 그대로입니다. 포트 변경이나 요청 한도처럼 이 파일에 있는 옵션을 쓰려면 [지금 파일](./docker-compose.yml)과 비교해서 맞춰 주세요.

## 비밀번호를 잊었을 때

서버에 셸로 들어갈 수 있으면 명령으로 초기화합니다.

```bash
# 관리자가 한 명이면 그 계정에 새 비밀번호를 만들어 보여 줍니다
docker compose exec api ./server reset-password

# 계정을 지정하거나, 비밀번호를 직접 정할 때
docker compose exec api ./server reset-password --username alice
docker compose exec api ./server reset-password --username alice --password 'S3cure-Pwd!'

# 2단계 인증 기기를 잃어버렸을 때
docker compose exec api ./server reset-password --clear-2fa
```

그 계정으로 로그인한 곳은 모두 로그아웃됩니다. 로그인한 다음 **계정 설정**에서 비밀번호를 다시 바꾸세요.

## Nginx Proxy Manager에서 옮겨 오기

[npm-to-npg](https://github.com/Aerya/npm-to-npg)로 NPM의 호스트를 NPG로 옮길 수 있습니다. 다른 분이 만들어 관리하는 스크립트입니다. 무엇이 옮겨지고 무엇이 빠지는지는 그쪽 README에 있습니다.

## API

화면에서 하는 일은 모두 REST API로도 됩니다. **설정 → API 토큰**에서 토큰을 만들어 `Authorization: Bearer ng_...` 헤더로 보내세요. API 문서(Swagger)는 `https://서버주소:81/api/docs`에 있습니다.

## 환경 변수

| 변수 | 설명 | 기본값 |
|------|------|--------|
| `DB_PASSWORD` | PostgreSQL 비밀번호 | (필수) |
| `JWT_SECRET` | 무작위 값으로 바꾸세요 (`openssl rand -hex 32`) | `docker-compose.yml`의 자리표시 값 |
| `TZ` | 시간대 | `UTC` |
| `DB_USER` | PostgreSQL 사용자 | `postgres` |
| `DB_NAME` | 데이터베이스 이름 | `nginx_proxy_guard` |
| `DOCKER_API_VERSION` | Docker API 버전 (시놀로지용) | 자동 감지 |
| `UI_PORT` | 관리 패널 호스트 포트 | `81` |
| `NGINX_HTTP_PORT` / `NGINX_HTTPS_PORT` | nginx 리슨 포트 (host 네트워크 모드; 80/443이 이미 사용 중일 때 변경, 예: Synology DSM) | `80` / `443` |
| `API_HOST_PORT` | nginx가 API에 접근하는 루프백 호스트 포트 (다른 서비스와 충돌 금지) | `9080` |
| `API_RATE_LIMIT_PER_MINUTE` | IP당 분당 API 요청 한도; `0` = 끔; Valkey에서 세며, Valkey가 없으면 API 메모리에서 셈 | `600` |
| `AUTH_RATE_LIMIT_PER_MINUTE` | 로그인 엔드포인트 전용 IP당 분당 한도; `0` = 끔; 세는 방식은 위와 같음 | `100` |
| `REDIS_URL` | API가 캐시로 쓰는 Valkey/Redis. 비워 두면 Valkey 없이 동작하며, 캐시와 rate limit 카운터를 API 프로세스 메모리에 둠 (NPG처럼 API 컨테이너가 하나일 때) | `redis://valkey:6379/0` |
| `NPG_LOCAL_CACHE_MAX_MB` | Valkey가 연결되지 않은 동안 쓰는 자체 메모리 캐시의 상한; 미설정 = API 메모리 한도(cgroup, `GOMEMLIMIT`, RAM 중 가장 작은 값)의 1/32을 4–64 MiB 범위로; `0` = 끔 | 자동 |
| `TRUSTED_PROXY_CIDR` | API가 `X-Forwarded-For` 홉으로 신뢰할 CIDR(쉼표 구분); 미설정 = 루프백/링크로컬/사설망 전부 신뢰 | (미설정) |

## 구성

nginx 1.30.9, ModSecurity 3.0.19, OWASP CRS 4.26.0, TimescaleDB(PostgreSQL 17), Valkey 9를 씁니다. API는 Go, 화면은 React로 만들었습니다. Valkey는 없어도 됩니다.

## 문의와 후원

버그나 필요한 기능은 [이슈](https://github.com/svrforum/nginxproxyguard/issues)에, 질문은 [Discussions](https://github.com/svrforum/nginxproxyguard/discussions)에 남겨 주세요. 보안 취약점은 공개 이슈로 올리지 말고 [SECURITY.md](./SECURITY.md)에 적힌 방법으로 알려 주세요.

[GitHub Sponsors](https://github.com/sponsors/svrforum)나 [Buy Me a Coffee](https://buymeacoffee.com/svrforum)로 후원할 수 있습니다.

## 라이선스

[MIT](LICENSE)
