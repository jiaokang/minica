# MiniCA

[![CI](https://github.com/jiaokang/minica/actions/workflows/ci.yml/badge.svg)](https://github.com/jiaokang/minica/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-17%2B-orange.svg)](pom.xml)

[English](README.md) | 简体中文

轻量级自建 CA，面向内部测试环境。支持 **SM2（国密）/ RSA 双根**、单/双证书签发、
延期、变更、补办、吊销（CRL），附带 Neo-brutalism 风格管理端 —— 单个约 42 MB 的 jar，
一个 SQLite 文件，不依赖任何外部服务。

> [!WARNING]
> MiniCA 是**测试用 CA**，不是生产 CA。CA 私钥存放在本地 PKCS#12 密钥库中，
> `/api/v1` 接口**没有鉴权**，服务默认明文 HTTP。请只在内网使用，
> 不要用它为真实业务流量签发证书。

---

## 功能

- **开箱即用双根** —— 首次启动自动生成一个 SM2（`sm2p256v1` + `SM3withSM2`）根和一个 RSA 2048 根。
- **单/双证书** —— `certType: sign` 签发签名证书；`certType: dual` 额外签发一张加密证书并返回其私钥。
- **完整生命周期** —— 延期、变更（换密钥）、补办、吊销，吊销后重建 CRL，证书内嵌 CRL 分发点。
- **根证书管理** —— 生成 SM2/RSA 根、导入 PKCS#12（含私钥）或仅证书（信任锚）、设置每种算法的默认签发根。
- **管理端** —— 证书统计、搜索筛选、详情页与 PEM 下载、CA 有效期进度、CRL 条目数、根证书管理。
  中英文双语，可在页头切换。
- **可选 API Key** —— 用 `X-API-Key` 或 `Authorization: Bearer` 保护 `/api/v1`，
  CA 证书 / CRL 发布接口保持匿名。
- **匿名发布接口** —— 验签方无需登录即可下载 CA 证书和 CRL。
- **单 jar、无外部数据库** —— SQLite WAL 模式，启动时幂等执行 schema。

---

## 快速开始

### Docker（推荐）

```bash
cp .env.example .env        # 修改 MINICA_KEY_PASSWORD 和 MINICA_ADMIN_PASSWORD
docker compose up -d --build
```

打开 <http://127.0.0.1:18081/admin/certs>，用 `MINICA_ADMIN_USERNAME` / `MINICA_ADMIN_PASSWORD` 登录
（未设置时为 `admin` / `admin123`）。

数据保存在 `minica-data` 卷里（`minica.db` + `minica-keys.p12`）。请做好备份，
并把其中的密钥库当作机密对待。

### Jar

```bash
./mvnw -DskipTests package
java -jar target/minica-1.0.0.jar
```

首次启动自动生成 SM2 / RSA 双根。

- API 健康检查：<http://127.0.0.1:18081/api/v1/health>
- 管理端：<http://127.0.0.1:18081/admin/certs>（默认 `admin` / `admin123`）

```bash
java -jar target/minica-1.0.0.jar \
  --server.port=18081 \
  --minica.db=/var/lib/minica/minica.db \
  --minica.keys=/var/lib/minica/minica-keys.p12 \
  --minica.key-password='<长随机口令>' \
  --minica.crl-base-url=https://ca.internal.example.com \
  --minica.admin-password='<长随机口令>'
```

---

## 配置

每项都有对应环境变量，所以 Docker 镜像不需要配置文件；命令行 `--minica.<key>=value` 优先级最高。

| 配置项 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `server.port` | `SERVER_PORT` | `18081` | |
| `minica.db` | `MINICA_DB` | `minica.db` | SQLite 数据库文件 |
| `minica.keys` | `MINICA_KEYS` | `minica-keys.p12` | 存放 CA 私钥的 PKCS#12 密钥库 |
| `minica.key-password` | `MINICA_KEY_PASSWORD` | `changeit` | **必须改**。后期再改会导致已有密钥库无法打开 |
| `minica.crl-base-url` | `MINICA_CRL_BASE_URL` | `http://127.0.0.1:18081` | 写入证书的 CRL 分发点，必须能被验签方访问 |
| `minica.admin-username` | `MINICA_ADMIN_USERNAME` | `admin` | 仅首次启动写入数据库 |
| `minica.admin-password` | `MINICA_ADMIN_PASSWORD` | `admin123` | **必须改**。仅首次启动写入；之后以数据库中的哈希为准 |
| `minica.validity-max-months` | `MINICA_VALIDITY_MAX_MONTHS` | `36` | API 允许的最长有效期（月） |
| `minica.api-key` | `MINICA_API_KEY` | 空 | `/api/v1` 的 API Key，逗号分隔可配多个；留空则不鉴权（启动告警） |
| `minica.default-subject` | `MINICA_DEFAULT_SUBJECT` | `C=CN,O=MiniCA,OU=MiniCA,CN=MiniCA Root CA` | 自动生成根的主体 DN |

### Docker 说明

- 镜像以 UID/GID `10001` 运行，只写 `/data`；请挂载该目录或使用命名卷。
- 容器时区由 `TZ` 控制（默认 `UTC`），镜像内已安装 `tzdata`。
- `JAVA_OPTS` 会原样传给 JVM。

---

## 接口

全部为 JSON，前缀 `/api/v1`。

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/api/v1/certs` | 申请（`certType: sign \| dual`） |
| `POST` | `/api/v1/certs/{sn}/extend` | 延期 |
| `POST` | `/api/v1/certs/{sn}/change` | 变更 |
| `POST` | `/api/v1/certs/{sn}/reissue` | 补办 |
| `POST` | `/api/v1/certs/{sn}/revoke` | 吊销 |
| `GET` | `/api/v1/certs/{sn}` | 查询单张（含 PEM） |
| `GET` | `/api/v1/certs` | 分页列表（支持筛选） |
| `GET` | `/api/v1/cas` | 可用 CA 列表 |
| `GET` | `/api/v1/cas/{caRef}/cert` | CA 证书（PEM） |
| `GET` | `/api/v1/cas/{caRef}/chain` | CA 链（PEM） |
| `GET` | `/api/v1/cas/{caRef}/crl` | CRL（DER） |
| `GET` | `/api/v1/health` | 健康检查 |

匿名发布接口（只需验签时使用）：

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/ca/{caRef}.crt` | CA 证书（PEM） |
| `GET` | `/ca/{caRef}.crl` | CRL（DER） |
| `GET` | `/health` | 健康检查 |

申请一张证书：

```bash
curl -s -X POST http://127.0.0.1:18081/api/v1/certs \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: <你的 MINICA_API_KEY>' \
  -d '{"csr":"<base64 DER PKCS#10>","certType":"dual","validityMonths":12,"keyId":"demo-001"}'
```

### 鉴权

设置 `MINICA_API_KEY`（或 `minica.api-key`）后，所有 `/api/v1` 接口都需要凭据：

```bash
# 两种头都可以
curl -H 'X-API-Key: <key>'  http://127.0.0.1:18081/api/v1/cas
curl -H 'Authorization: Bearer <key>' http://127.0.0.1:18081/api/v1/cas
```

- 支持逗号分隔的多个 key，可在不停机的情况下轮换。
- 比较使用定长比较，失败会记录客户端地址。
- 缺少或错误的 key 返回 `401`，带 `WWW-Authenticate: Bearer` 和 JSON 错误体。
- `GET /api/v1/health`、`/health`、`/ca/{caRef}.crt`、`/ca/{caRef}.crl` 永远不需要凭据。
- 未配置 key 时接口保持开放，启动日志会告警 —— 除了一次性本地实例，都应该配置。

完整请求/响应说明见 [docs/api-integration.md](docs/api-integration.md)。

### 证书模板

证书主题完全取自 CSR，CA 不改写申请者主体（仅按 RFC 5280 把 `C` 重新编码为 `PrintableString`）。
签发结果包含 `basicConstraints`、`keyUsage`、`subjectKeyIdentifier`、
`authorityKeyIdentifier`、`cRLDistributionPoints`。
目前**不支持** SAN、EKU、OCSP，详见 [docs/development.md](docs/development.md)。

---

## 管理端

- **证书页** —— 统计卡（有效 / 吊销 / 30 天到期 / 总数）、按状态/类型/算法搜索筛选、吊销弹窗、详情页 PEM 下载。
- **CA 管理页** —— 有效期进度条、CRL 条目数、下载 CA 证书与 CRL、重建 CRL。
- **根证书页** —— 生成 SM2/RSA 根、导入 PKCS#12（含私钥）或仅证书、按算法设为默认。

界面支持中英文，用页头的 `中文 / EN` 切换（保存在 `minica_lang` cookie 里），
也可以在任何管理端地址后加 `?lang=en` / `?lang=zh-CN`。
主题为 Neo-brutalism（粗黑边框、硬阴影、纸感底色）。

---

## 构建与测试

需要 JDK 17 或更高版本（构建产物为 Java 17 字节码）。`mvnw` 是 script-only 类型，
首次执行会自行下载 Maven 3.9.7。在 Linux/macOS 上如果报 `Permission denied`，
先执行一次 `chmod +x mvnw`（仓库在 Windows 上开发，可能丢失可执行位）。

```bash
./mvnw -DskipTests package    # → target/minica-1.0.0.jar
./mvnw verify                 # 21 个测试（13 集成 + 8 单元）
```

测试覆盖：SM2 单证/双证、RSA、延期、变更、补办、吊销、CRL 内容与原因映射、
有效期边界、非法国家码 DN、伪造 CSR，以及 API Key 拦截器。

### 管理端样式

Tailwind 已预编译进 `src/main/resources/static/css/tailwind.css` 并随仓库提交，
**构建和运行都不需要 Node.js**。只有在改模板或 `tailwind.config.js` 时才需要重新生成：

```bash
npm install        # 仅首次
npm run build:css  # 重新生成已提交的 CSS
```

---

## 目录结构

```
src/main/java/minica/
  api/          REST 接口（/api/v1）
  admin/        管理端控制器 + 会话认证拦截器
  publish/      匿名 CA 证书 / CRL 接口
  service/      CertService、CaService、CrlService、KeyService、AdminUserService
  repo/         JdbcTemplate 数据访问（SQLite）
  domain/       Certificate、CaRoot
src/main/resources/
  templates/    Thymeleaf 页面（Neo-brutalism）
  static/css/   共享主题样式
  schema.sql    幂等 schema，启动时执行
docs/
  api-integration.md   /api/v1 集成文档
  development.md       开发设计文档
```

---

## 安全说明

本项目刻意定位为**测试 CA**。若要用于重要场景，请先注意：

- `/api/v1` **没有鉴权**。能访问端口的人都能签发和吊销证书。
- 服务默认监听所有网卡且使用明文 HTTP，请在前面加反向代理做 TLS。
- CA 私钥只由 `MINICA_KEY_PASSWORD` 保护的 PKCS#12 文件保管，请保护文件与口令。
- `certType: dual` 签发的加密证书私钥**未加密**存储在 SQLite 中。
- 没有审计日志。

---

## 许可证

[Apache License 2.0](LICENSE)。
