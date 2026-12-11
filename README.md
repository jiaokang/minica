# MiniCA

[![CI](https://github.com/jiaokang/minica/actions/workflows/ci.yml/badge.svg)](https://github.com/jiaokang/minica/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-17%2B-orange.svg)](pom.xml)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-2.7-6db33f.svg)](pom.xml)

English | [简体中文](README.zh-CN.md)

A lightweight, self-hosted certificate authority for internal and test environments.
Dual **SM2** (Chinese national standard) and **RSA** root CAs, single or dual certificate
issuance from a PKCS#10 CSR, renewal / re-key / reissue / revocation with CRL, plus a
Neo-brutalism admin console — one ~42 MB jar, one SQLite file, no external services.

> [!WARNING]
> MiniCA is a **test CA**, not a production CA.
> CA private keys live in a local PKCS#12 keystore, the `/api/v1` API is **not authenticated**,
> and the server speaks plain HTTP. Keep it inside a trusted network, and never use it to issue
> certificates for real traffic.

---

## Features

- **Dual roots out of the box** — one SM2 (`sm2p256v1`, `SM3withSM2`) and one RSA 2048 root,
  generated automatically on first start.
- **Single or dual certificates** — `certType: sign` issues a signing certificate;
  `certType: dual` also issues a matching encryption certificate and returns its private key.
- **Full lifecycle** — extend (renew), change (re-key), reissue, revoke, with CRL regeneration
  and a CRL Distribution Point embedded in every issued certificate.
- **Root management** — generate new SM2/RSA roots, import an existing root from PKCS#12
  (with private key) or as a certificate-only trust anchor, set the per-algorithm default.
- **Admin console** — certificate stats, search/filter, detail view with PEM download,
  CA validity bars, CRL entry counts, root management. Bilingual (Chinese / English),
  switchable from the header.
- **Optional API keys** — protect `/api/v1` with `X-API-Key` or `Authorization: Bearer`;
  the CA certificate / CRL publish endpoints stay anonymous.
- **Anonymous publish endpoints** — verifiers fetch the CA certificate and CRL without logging in.
- **Single jar, no external DB** — SQLite in WAL mode, schema applied idempotently on startup.

---

## Quick start

### Docker (recommended)

```bash
cp .env.example .env        # set MINICA_KEY_PASSWORD and MINICA_ADMIN_PASSWORD
docker compose up -d --build
```

Then open <http://127.0.0.1:18081/admin/certs> and sign in with `MINICA_ADMIN_USERNAME` /
`MINICA_ADMIN_PASSWORD` (defaults `admin` / `admin123` if you did not set them).

State lives in the `minica-data` volume (`minica.db` + `minica-keys.p12`). Back it up, and treat
the keystore inside it as a secret.

### Jar

```bash
./mvnw -DskipTests package
java -jar target/minica-1.0.0.jar
```

First start generates the SM2 and RSA roots automatically.

- API health: <http://127.0.0.1:18081/api/v1/health>
- Admin console: <http://127.0.0.1:18081/admin/certs> (default `admin` / `admin123`)

```bash
java -jar target/minica-1.0.0.jar \
  --server.port=18081 \
  --minica.db=/var/lib/minica/minica.db \
  --minica.keys=/var/lib/minica/minica-keys.p12 \
  --minica.key-password='<long-random-secret>' \
  --minica.crl-base-url=https://ca.internal.example.com \
  --minica.admin-password='<long-random-secret>'
```

---

## Configuration

Every setting has an environment variable, so the Docker image needs no config file.
Command-line `--minica.<key>=value` overrides both.

| Property | Environment variable | Default | Notes |
|---|---|---|---|
| `server.port` | `SERVER_PORT` | `18081` | |
| `minica.db` | `MINICA_DB` | `minica.db` | SQLite database file |
| `minica.keys` | `MINICA_KEYS` | `minica-keys.p12` | PKCS#12 keystore holding CA private keys |
| `minica.key-password` | `MINICA_KEY_PASSWORD` | `changeit` | **Change it.** Changing later makes the existing keystore unreadable |
| `minica.crl-base-url` | `MINICA_CRL_BASE_URL` | `http://127.0.0.1:18081` | Baked into certificates as the CRL DP — must be reachable by verifiers |
| `minica.admin-username` | `MINICA_ADMIN_USERNAME` | `admin` | Seeded on first start only |
| `minica.admin-password` | `MINICA_ADMIN_PASSWORD` | `admin123` | **Change it.** Seeded on first start only; later runs read the hash from the database |
| `minica.validity-max-months` | `MINICA_VALIDITY_MAX_MONTHS` | `36` | Upper bound accepted by the API |
| `minica.api-key` | `MINICA_API_KEY` | *(empty)* | Comma-separated API keys for `/api/v1`. Empty = unauthenticated (startup warning) |
| `minica.default-subject` | `MINICA_DEFAULT_SUBJECT` | `C=CN,O=MiniCA,OU=MiniCA,CN=MiniCA Root CA` | Subject DN of the auto-generated roots |

### Docker notes

- The image runs as UID/GID `10001` and only writes to `/data`; mount it or use the named volume.
- The container timezone follows `TZ` (default `UTC`); `tzdata` is installed.
- `JAVA_OPTS` is passed straight to the JVM.

---

## API

All JSON, all under `/api/v1`.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/certs` | Issue (`certType: sign \| dual`) |
| `POST` | `/api/v1/certs/{sn}/extend` | Renew |
| `POST` | `/api/v1/certs/{sn}/change` | Re-key (subject change) |
| `POST` | `/api/v1/certs/{sn}/reissue` | Reissue (key compromise) |
| `POST` | `/api/v1/certs/{sn}/revoke` | Revoke |
| `GET` | `/api/v1/certs/{sn}` | Fetch one certificate (PEM included) |
| `GET` | `/api/v1/certs` | Paged list with filters |
| `GET` | `/api/v1/cas` | List issuable CAs |
| `GET` | `/api/v1/cas/{caRef}/cert` | CA certificate (PEM) |
| `GET` | `/api/v1/cas/{caRef}/chain` | CA chain (PEM) |
| `GET` | `/api/v1/cas/{caRef}/crl` | CRL (DER) |
| `GET` | `/api/v1/health` | Health check |

Anonymous publish endpoints, for anything that only needs to verify:

| Method | Path | Description |
|---|---|---|
| `GET` | `/ca/{caRef}.crt` | CA certificate (PEM) |
| `GET` | `/ca/{caRef}.crl` | CRL (DER) |
| `GET` | `/health` | Health check |

Issue a certificate:

```bash
curl -s -X POST http://127.0.0.1:18081/api/v1/certs \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: <your-minica-api-key>' \
  -d '{"csr":"<base64 DER PKCS#10>","certType":"dual","validityMonths":12,"keyId":"demo-001"}'
```

### Authentication

Set `MINICA_API_KEY` (or `minica.api-key`) to protect every `/api/v1` endpoint:

```bash
# either header works
curl -H 'X-API-Key: <key>'  http://127.0.0.1:18081/api/v1/cas
curl -H 'Authorization: Bearer <key>' http://127.0.0.1:18081/api/v1/cas
```

- Multiple comma-separated keys are accepted, so you can rotate without downtime.
- Keys are compared in constant time; failed attempts are logged with the client address.
- A missing or wrong key returns `401` with `WWW-Authenticate: Bearer` and a JSON body.
- `GET /api/v1/health`, `/health`, `/ca/{caRef}.crt` and `/ca/{caRef}.crl` never require a key.
- If no key is configured the API stays open and logs a warning at startup — set a key
  for anything that is not a disposable local instance.

Full request/response reference: [docs/api-integration.md](docs/api-integration.md) (Chinese).

### Certificate profile

Certificates are issued from the CSR as-is: the subject is taken from the PKCS#10 request
(only the `C` attribute is re-encoded as a `PrintableString`, as RFC 5280 requires) and is
never rewritten. Issued certificates carry `basicConstraints`, `keyUsage`,
`subjectKeyIdentifier`, `authorityKeyIdentifier` and `cRLDistributionPoints`.
SAN/EKU/OCSP are not supported yet — see [docs/development.md](docs/development.md).

---

## Admin console

- **Certificates** — stats cards (valid / revoked / expiring in 30 days / total), search and
  filter by status, type and algorithm, revoke dialog, detail page with PEM download.
- **CAs** — validity progress bar, CRL entry count, download CA certificate and CRL,
  rebuild CRL.
- **Roots** — generate a new SM2/RSA root, import PKCS#12 (with key) or certificate-only,
  set the default per algorithm.

The UI ships in Chinese and English; use the `中文 / EN` switch in the header (stored in the
`minica_lang` cookie), or append `?lang=en` / `?lang=zh-CN` to any admin URL.
The theme is Neo-brutalism (thick ink borders, hard offset shadows, paper background).

---

## Build and test

Requires JDK 17 or newer (the build targets Java 17 bytecode). `mvnw` is a script-only wrapper,
so the first run downloads Maven 3.9.7. On Linux/macOS run `chmod +x mvnw` once if the
executable bit was lost (the repository is developed on Windows).

```bash
./mvnw -DskipTests package    # → target/minica-1.0.0.jar
./mvnw verify                 # 13 integration tests
```

Tests cover SM2 single/dual issuance, RSA issuance, renew, change, reissue, revocation,
CRL content and reason mapping, validity bounds, bad-country DN rejection and forged CSR
rejection, plus the API-key interceptor.

### Admin console styles

Tailwind is compiled ahead of time into `src/main/resources/static/css/tailwind.css`, which is
committed — **Node.js is not required** to build or run MiniCA. Only if you change templates or
`tailwind.config.js` do you need to rebuild it:

```bash
npm install        # first time only
npm run build:css  # regenerates the committed CSS
```

---

## Project layout

```
src/main/java/minica/
  api/          REST API (/api/v1)
  admin/        Admin console controller + session auth interceptor
  publish/      Anonymous CA certificate / CRL endpoints
  service/      CertService, CaService, CrlService, KeyService, AdminUserService
  repo/         JdbcTemplate repositories (SQLite)
  domain/       Certificate, CaRoot
src/main/resources/
  templates/    Thymeleaf pages (Neo-brutalism)
  static/css/   Shared theme additions
  schema.sql    Idempotent schema, applied on startup
docs/
  api-integration.md   API integration guide (Chinese)
  development.md       Design document (Chinese)
```

---

## Security notes

This is deliberately a **test** CA. Before relying on it for anything that matters:

- The `/api/v1` API has **no authentication**. Anyone who can reach the port can issue and
  revoke certificates.
- The server binds all interfaces and serves plain HTTP by default. Terminate TLS in front of it.
- CA private keys are stored in a PKCS#12 file protected only by `MINICA_KEY_PASSWORD`.
  Protect the file and the password.
- Encryption-certificate private keys issued with `certType: dual` are stored **unencrypted**
  in the SQLite database.
- There is no audit log.

---

## License

[Apache License 2.0](LICENSE).
