# MiniCA — 内部测试 CA 服务

公司内部轻量级 CA，作为「数字证书服务」的测试上游。支持 SM2/RSA 双根、双证书签发、延期、变更、补办、吊销（CRL），以及一个 Neo-brutalism 风格管理端。

> 仅限内网测试环境，CA 私钥存本地密钥库，不要在生产环境部署。

---

## 快速启动

```bash
java -jar minica-1.0.0.jar
```

首次启动自动生成 SM2 / RSA 双根 CA，开箱即用。

- API：http://127.0.0.1:18081/api/v1/health
- 管理端：http://127.0.0.1:18081/admin/certs（默认账号 admin/admin123）

---

## 配置

```bash
java -jar minica-1.0.0.jar \
  --server.port=18081 \
  --minica.db=minica.db \
  --minica.keys=minica-keys.p12 \
  --minica.key-password=changeit \
  --minica.crl-base-url=http://127.0.0.1:18081 \
  --minica.admin-username=admin \
  --minica.admin-password=admin123 \
  --minica.validity-max-months=36
```

**部署必改：`minica.key-password` 和 `minica.admin-password`**

---

## 构建

```bash
mvn -DskipTests package
# → target/minica-1.0.0.jar（约 41MB，含所有依赖）
```

---

## 测试

```bash
mvn test
# 10 个测试：SM2单证/双证、RSA、延期、吊销、变更、补办、CRL、边界校验、伪造CSR
```

---

## 接口速览

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/certs` | 申请（`certType: sign/dual`） |
| POST | `/api/v1/certs/{sn}/extend` | 延期 |
| POST | `/api/v1/certs/{sn}/change` | 变更 |
| POST | `/api/v1/certs/{sn}/reissue` | 补办 |
| POST | `/api/v1/certs/{sn}/revoke` | 吊销 |
| GET  | `/api/v1/certs/{sn}` | 查询 |
| GET  | `/api/v1/certs` | 分页列表 |
| GET  | `/api/v1/cas` | CA 列表 |
| GET  | `/api/v1/cas/{caRef}/cert` | CA 证书 PEM |
| GET  | `/api/v1/cas/{caRef}/crl` | CRL DER |
| GET  | `/health` | 健康检查 |

详见 [docs/api-integration.md](docs/api-integration.md)。

---

## 管理端功能

- **证书页**：统计卡（有效/吊销/30天到期/总数）、搜索筛选表格、吊销弹窗
- **CA 管理页**：CA 有效期进度条、CRL 条目数、下载/重建 CRL
- **根证书页**：生成新根（SM2/RSA）、导入根（PKCS12 含私钥 / 仅证书信任锚）、设为默认

---

## 技术栈

- Spring Boot 2.7 + Thymeleaf
- BouncyCastle 1.70（SM2/RSA/CRL）
- SQLite WAL（单文件，无外部数据库）
- Tailwind CSS（Neo-brutalism 风格管理端）
- 单 JAR 部署

---

## 文件说明

```
minica.db          SQLite 数据库（证书/CA/管理员）
minica-keys.p12    CA 密钥库（PKCS12）
docs/
  api-integration.md   /api/v1 集成文档（给数字证书服务）
  development.md        开发设计文档
```
