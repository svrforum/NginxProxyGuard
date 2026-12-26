<div align="center">

# Nginx Proxy Guard

### Make Your Nginx Smarter & Safer

[English](./README.md) | **한국어**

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
  <strong>직관적인 웹 UI를 통해 프록시 호스트, SSL 인증서,<br/>보안 규칙을 관리할 수 있는 안전하고 빠른 솔루션</strong>
</p>

<p align="center">
  <a href="https://nginxproxyguard.com">🌐 웹사이트</a> •
  <a href="https://nginxproxyguard.com/ko/docs">📖 문서</a> •
  <a href="#-주요-기능">✨ 기능</a> •
  <a href="#-빠른-시작">🚀 빠른 시작</a> •
  <a href="#-기술-스택">🛠 기술 스택</a> •
  <a href="#-api-문서">📚 API</a>
</p>

<p align="center">
  <em>이 프로젝트가 마음에 드신다면, 후원이 큰 힘이 됩니다 ↓</em><br/>
  <a href="https://github.com/sponsors/svrforum" target="_blank"><img src="https://img.shields.io/badge/%ED%9B%84%EC%9B%90-GitHub%20Sponsors-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors로 Nginx Proxy Guard 후원하기"></a>
  <a href="https://buymeacoffee.com/svrforum" target="_blank"><img src="https://img.shields.io/badge/%E2%98%95%20Buy%20Me%20a%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>
</p>

---

</div>

## ✨ 주요 기능

nginx를 웹 화면에서 관리하고, 보안 기능은 처음부터 들어 있습니다. 화면에서 바꾸면 nginx 설정을 만들어 `nginx -t`로 검사한 뒤 적용하고, 검사에 실패하면 이전 설정을 그대로 둡니다.

![프록시 호스트 목록](./docs/images/proxy-hosts.ko.png)

### 🌱 도메인과 주소만 넣으면 사이트가 열립니다
- 도메인과 서비스 주소를 넣거나 Docker 컨테이너를 고르면 끝입니다.
- Let's Encrypt 인증서는 NPG가 받고 갱신합니다. 받지 못하면 무엇이 막고 있는지 알려 주고 계속 시도하며, 그동안 사이트는 HTTP로 열립니다.
- **Cloudflare**, **AWS Route 53**, **DuckDNS**, **Dynu**, **IONOS**, **OVHcloud**의 DNS로 와일드카드 인증서를 받고, 가지고 있는 인증서도 올려 씁니다.
- HTTP/2, HTTP/3, WebSocket, 캐시, 로드 밸런싱, 리다이렉트, 점검 페이지와, 웹 사이트가 아닌 서비스를 위한 TCP/UDP 전달을 지원합니다.

### 🛡️ 사이트마다 보호 수준 하나
- **끔, 최소, 보통, 강함** 중에서 고르면 취약점 공격 차단과 WAF(ModSecurity v3 + OWASP Core Rule Set)가 그에 맞게 켜집니다. 민감도와 기준 점수를 직접 정할 수도 있습니다.
- 사이트마다 무엇이 켜져 있는지 표 하나로 보고, 여러 사이트를 한 번에 바꾸거나 되돌립니다.
- **막기 전에 먼저 봅니다**: 새로 설치한 NPG의 WAF는 기록만 합니다. 차단했다면 무엇이 막혔을지 정상으로 보이는 요청부터 보여 주므로, 버튼으로 허용한 뒤 차단을 켜면 됩니다.

![호스트마다 켜진 보호를 표로 보는 화면](./docs/images/protection.ko.png)

![막혔을 요청을 보는 화면](./docs/images/would-be-blocked.ko.png)

### 🔎 왜 막혔는지 바로 찾기
- 차단 페이지에 짧은 문의 코드가 나옵니다. 그 코드나 방문자 IP, 도메인을 넣으면 무엇이 막는지 나오고 그 자리에서 풀 수 있습니다.
- 예외는 경로 하나, 인자 하나까지 좁힐 수 있고, 통과시키는 것은 모두 한 목록에서 봅니다.

### 🚧 나머지 막기
- 국가와 클라우드 사업자(MaxMind GeoIP2), 악성 봇 80여 종과 AI 크롤러 50여 종, 요청 수 제한, 차단 경로, 공개 차단 목록. 원하는 곳에서는 막는 대신 CAPTCHA를 보여 줍니다.
- Fail2ban과 WAF가 IP를 자동으로 차단하고, 모르는 도메인으로 들어온 접속도 셉니다. 내부 네트워크는 뺄 수 있습니다.
- IP, 대역, 도메인 이름으로 정하는 접근 목록(비밀번호 선택), **Authelia**·**Authentik**이나 직접 정한 인증 제공자로 로그인(ForwardAuth).

### 📊 무슨 일이 있는지 보기
- 대시보드 맨 위에 지금 볼 것이 모입니다. 응답 없는 사이트, 곧 만료될 인증서, 실패한 백업 같은 것입니다.
- 모든 요청을 **TimescaleDB**에 압축해 보관하고 차단 이유, 국가, 상태 코드, 주소로 찾습니다.
- Discord, Telegram, 웹훅으로 바로 또는 하루 한 번 요약해 알립니다.

![대시보드](./docs/images/dashboard.ko.png)

### 🔐 여럿이, 안전하게
- 역할이 있는 사용자, 2단계 인증, OpenID Connect 로그인(Keycloak 등), 권한을 따로 정하는 API 토큰, 감사 로그.
- 예약 백업, 집 IP가 바뀌어도 따라가는 DDNS(Cloudflare, DuckDNS, Dynu, Infomaniak), 포트를 열 수 없는 서버를 위한 **Cloudflare Tunnel** 내장.
- `Ctrl+K`로 모든 화면, 호스트, 설정을 찾습니다. 한국어와 영어, 밝은 화면과 어두운 화면, 색 테마 6가지.

v2.x에서 올리셨나요? [v3.0에서 바뀐 곳](https://nginxproxyguard.com/ko/docs/moving-to-v3)에 옛 이름과 새 이름을 나란히 적어 두었습니다.

---

## 🛠 기술 스택

**견고한 기술 스택** - 현대적인 기술과 마이크로서비스 아키텍처로 설계

| 기술 | 용도 |
|------|------|
| **Nginx 1.30.9** | HTTP/3 & QUIC을 지원하는 고성능 HTTP 및 stream 리버스 프록시 코어 |
| **TimescaleDB (PostgreSQL 17)** | 로그 자동 압축을 위한 시계열 최적화 데이터베이스 |
| **Valkey 9** | Redis 호환 고속 캐싱 및 세션 관리 (선택 — 없으면 API가 크기 제한이 있는 자체 메모리에 캐시) |
| **Go 1.26 (Echo v4)** | 효율적인 리소스 관리와 동시성 처리 백엔드 API |
| **React 19 & TypeScript 6** | 타입 안전성과 컴포넌트 기반의 모던 UI (Vite 8 + Tailwind 4) |
| **ModSecurity v3.0.19** | OWASP Core Rule Set v4.26.0 기반 웹 애플리케이션 방화벽 |
| **MaxMind GeoIP2** | 국가별 접근 제어를 위한 지리 IP 데이터베이스 |

---

## 🚀 빠른 시작

**1분 안에 시작하기** - Docker Compose로 Nginx Proxy Guard 실행

### 필요 조건

- Docker 24.0+ 및 Docker Compose v2
- linux/amd64 또는 linux/arm64 호스트 (Raspberry Pi 4/5 등 ARM64 서버 지원)
- (선택) GeoIP용 [MaxMind 라이선스 키](https://www.maxmind.com/en/geolite2/signup)

### 설치

```bash
# 1. 디렉토리 생성
mkdir -p ~/nginx-proxy-guard && cd ~/nginx-proxy-guard

# 2. 파일 다운로드
wget https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/docker-compose.yml
wget -O .env https://raw.githubusercontent.com/svrforum/nginxproxyguard/main/env.example

# 3. 보안 시크릿 자동 생성
sed -i "s/DB_PASSWORD=.*/DB_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" .env

# 4. 서비스 시작
docker compose up -d
```

### 접속

| 서비스 | URL |
|--------|-----|
| 관리 패널 | https://localhost:81 |
| HTTP 프록시 | http://localhost:80 |
| HTTPS 프록시 | https://localhost:443 |

**기본 로그인**: `admin` / `admin` (첫 로그인 후 반드시 변경!)

> **보안 안내**
> - **v2.24.6**부터 기본 자격 증명을 변경하기 전까지 서버가 모든 보호 API를 차단합니다(초기 설정 게이트). 갓 설치된 인스턴스를 `admin`/`admin`으로 탈취할 수 없습니다.
> - **관리 패널(81 포트)을 인터넷에 노출하지 마세요.** LAN/VPN 안에 두거나, 액세스 리스트 + 2FA로 보호된 프록시 호스트 뒤에 두는 것을 권장합니다.
> - 취약점을 발견하셨나요? 공개 이슈 대신 비공개로 신고해주세요 — [SECURITY.md](./SECURITY.md) 참조.

> **비밀번호 정책 (v2.2.0+)**: 새 비밀번호는 최소 10자 이상이며, 대문자, 소문자, 숫자, 특수문자를 포함해야 합니다. 흔한 비밀번호는 차단됩니다.

### 업데이트

```bash
docker compose pull
docker compose up -d
```

### 관리자 비밀번호 초기화

비밀번호나 2FA 디바이스를 분실했을 때, 호스트 쉘 접근이 가능하다면 DB를 직접 건드리지 않고 CLI로 복구할 수 있습니다.

```bash
# admin 사용자가 한 명이면 자동으로 그 계정에 임의 비밀번호를 발급
docker compose exec api ./server reset-password

# 특정 사용자 지정
docker compose exec api ./server reset-password --username alice

# 임의 생성 대신 직접 비밀번호 지정 (8자 이상, 72바이트 이하)
docker compose exec api ./server reset-password --username alice --password 'S3cure-Pwd!'

# TOTP secret까지 같이 초기화하고 2FA 비활성화
docker compose exec api ./server reset-password --clear-2fa
```

성공 시 적용되는 사항:
- 새 bcrypt `password_hash` 기록
- 해당 사용자의 실패 `login_attempts` 정리 (IP 락아웃 회피)
- 해당 사용자의 모든 활성 `auth_session` 무효화 — 정상 사용자도, 토큰을 탈취한 누군가도 새 비밀번호로 다시 로그인해야 함
- `system_logs`에 `Password reset via CLI` 감사 항목 기록 (`source=audit`)

출력된 비밀번호로 로그인한 뒤, **계정 설정**에서 즉시 본인이 원하는 비밀번호로 다시 변경하세요.

### 업그레이드 안내

모든 버전은 완전히 하위 호환됩니다. 수동 마이그레이션 없이 시작 시 데이터베이스 스키마가 자동으로 업그레이드됩니다. 최신 이미지를 받아 컨테이너를 재생성하기만 하면 됩니다.

> **compose 수준의 새 옵션**(포트 재정의, API/로그인 속도 제한, `TRUSTED_PROXY_CIDR`, 컨테이너 로그 용량 제한, capability 제거)은 `docker-compose.yml`을 갱신한 설치에만 적용됩니다 — 이미지만 받으면 예전 compose 파일이 그대로 남습니다. 업그레이드 후 현재 [docker-compose.yml](./docker-compose.yml)과 비교하세요. 변경 내역은 [최신 릴리즈](https://github.com/svrforum/NginxProxyGuard/releases)와 [주요 기능](#-주요-기능)을 참조하세요.

### Nginx Proxy Manager에서 옮겨 오기

[npm-to-npg](https://github.com/Aerya/npm-to-npg)는 Nginx Proxy Manager의 호스트를 두 쪽 API로 NPG에 옮겨 주는 대화형 스크립트입니다. 별도 저장소에서 관리되는 커뮤니티 도구이며, 무엇을 옮기고 무엇을 건너뛰는지는 그 README에 정리돼 있습니다.

---

## 📚 API 문서

Nginx Proxy Guard는 자동화 및 통합을 위한 포괄적인 REST API를 제공합니다.

### 인증

모든 API 엔드포인트는 다음을 통해 인증이 필요합니다:
- **세션 토큰**: `Authorization: Bearer <token>` (`POST /api/v1/auth/login` 응답의 `token` 필드, 2FA 사용 시에는 `POST /api/v1/auth/verify-2fa` 응답)
- **API 토큰**: `Authorization: Bearer ng_<api_token>` (자동화용)

### 주요 엔드포인트

| 엔드포인트 | 설명 |
|----------|------|
| `POST /api/v1/auth/login` | 인증 및 세션 토큰 획득 |
| `GET /api/v1/proxy-hosts` | 모든 프록시 호스트 목록 |
| `POST /api/v1/proxy-hosts` | 새 프록시 호스트 생성 |
| `GET /api/v1/certificates` | SSL 인증서 목록 |
| `POST /api/v1/certificates` | 새 인증서 요청 |
| `GET /api/v1/waf/rules` | WAF 규칙 목록 |
| `POST /api/v1/backups` | 백업 생성 |
| `GET /api/v1/filter-subscriptions` | 구독한 차단 목록 |
| `GET /api/v1/dashboard` | 대시보드 통계 |

### Swagger UI

API 문서(Swagger UI)는 다음 주소에서 제공됩니다:
```
https://localhost:81/api/docs
```
원본 OpenAPI 3.0 스펙은 `https://localhost:81/api/docs/swagger.yaml`에서 받을 수 있습니다.

---

## ⚙️ 환경 변수

| 변수 | 설명 | 기본값 |
|------|------|--------|
| `DB_PASSWORD` | PostgreSQL 비밀번호 | (필수) |
| `JWT_SECRET` | 애플리케이션 시크릿 — 무작위 값으로 설정 (`openssl rand -hex 32`) | `docker-compose.yml` 플레이스홀더 (변경 필요) |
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

---

## 📖 추가 정보

- **웹사이트**: [nginxproxyguard.com](https://nginxproxyguard.com)
- **문서**: [nginxproxyguard.com/docs](https://nginxproxyguard.com/ko/docs)

---

## ☕ 후원

Nginx Proxy Guard가 유용하셨다면, 프로젝트를 후원해주세요! [GitHub Sponsors](https://github.com/sponsors/svrforum)는 플랫폼 수수료가 없어 개발에 가장 직접적인 도움이 됩니다.

<a href="https://github.com/sponsors/svrforum" target="_blank"><img src="https://img.shields.io/badge/%E2%9D%A4%20GitHub%20Sponsors%EB%A1%9C%20%ED%9B%84%EC%9B%90-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors로 후원하기" height="50"></a>
<a href="https://buymeacoffee.com/svrforum" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50"></a>

---

## 📄 라이선스

이 프로젝트는 MIT 라이선스에 따라 배포됩니다 - 자세한 내용은 [LICENSE](LICENSE) 파일을 참조하세요.

## 💬 지원

- [웹사이트](https://nginxproxyguard.com) - 문서 및 가이드
- [GitHub Issues](https://github.com/svrforum/nginxproxyguard/issues) - 버그 리포트 및 기능 요청
- [Discussions](https://github.com/svrforum/nginxproxyguard/discussions) - 질문 및 커뮤니티
- [GitHub Sponsors](https://github.com/sponsors/svrforum) - 프로젝트 후원 (수수료 없음)
- [Buy Me a Coffee](https://buymeacoffee.com/svrforum) - 프로젝트 후원

---

<div align="center">
  <sub>© 2025-2026 Nginx Proxy Guard. 강력하고 안전하고 빠른 Nginx 프록시 매니저 & WAF.</sub>
</div>
