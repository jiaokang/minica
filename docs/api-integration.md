# MiniCA `/api/v1` 集成文档

> 适用方：数字证书服务（统一证书入口）集成 MiniCA 作为内部测试上游 CA。
> MiniCA 版本：1.0.0 | 默认端口：18081 | 无鉴权（内网使用）

---

## 1. 通用约定

### 1.1 请求格式

| 项目 | 说明 |
|---|---|
| Content-Type | `application/json;charset=UTF-8` |
| 证书格式 | Base64(DER)，即 PEM 去掉头尾行后的内容 |
| 序列号格式 | hex 小写，如 `a3f2b1c4d5e6f7a8` |
| 时间格式 | ISO-8601，如 `2026-12-10T14:20:50.112` |
| 鉴权 | 配置 `MINICA_API_KEY` 后必须携带（见 1.2）；未配置时匿名可访问 |

### 1.2 鉴权

服务端配置了 `MINICA_API_KEY`（或 `minica.api-key`，逗号分隔可配多个用于轮换）后，
所有 `/api/v1/**` 请求都必须带凭据，两种方式任选：

```
X-API-Key: <key>
```
或
```
Authorization: Bearer <key>
```

缺少或错误时返回：

```json
HTTP 401
WWW-Authenticate: Bearer realm="minica"

{"error":"unauthorized","message":"missing or invalid API key"}
```

以下接口**不需要**凭据：`GET /api/v1/health`、`GET /health`、`GET /ca/{caRef}.crt`、
`GET /ca/{caRef}.crl`。

> 未配置 key 时服务保持向后兼容（匿名可访问），但启动日志会打印告警。
> 集成方升级前请先确认服务端是否已开启鉴权。

### 1.3 成功响应

HTTP 状态码：
- `200 OK`：查询、吊销、延期
- `201 Created`：申请、变更、补办

### 1.4 错误响应

```json
HTTP 400 / 404 / 409 / 500
{
  "error": "invalid_request",
  "message": "validityMonths 必须在 1-36 之间，当前: 0",
  "timestamp": "2026-12-10T14:20:50.112"
}
```

| error | HTTP | 场景 |
|---|---|---|
| `invalid_request` | 400 | 参数错误（validity越界、CSR无效、算法不匹配、已吊销证书再延期） |
| `unauthorized` | 401 | 缺少或错误的 API Key |
| `not_found` | 404 | 序列号不存在 |
| `internal_error` | 500 | 内部异常 |

---

## 2. 接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/certs` | 申请证书（单/双） |
| POST | `/api/v1/certs/{sn}/extend` | 延期 |
| POST | `/api/v1/certs/{sn}/change` | 变更（新 CSR 必填） |
| POST | `/api/v1/certs/{sn}/reissue` | 补办（新 CSR 必填） |
| POST | `/api/v1/certs/{sn}/revoke` | 吊销 |
| GET  | `/api/v1/certs/{sn}` | 查询单张证书 |
| GET  | `/api/v1/certs` | 分页列表 |
| GET  | `/api/v1/cas` | 可用 CA 列表 |
| GET  | `/api/v1/cas/{caRef}/cert` | CA 证书 PEM |
| GET  | `/api/v1/cas/{caRef}/crl` | CRL（DER） |
| GET  | `/api/v1/cas/{caRef}/chain` | 证书链 PEM |
| GET  | `/api/v1/health` | 健康检查 |

---

## 3. 接口详情

### 3.1 申请证书

```
POST /api/v1/certs
```

**请求体**

```json
{
  "csr": "<Base64 DER PKCS#10>",
  "validityMonths": 12,
  "certType": "sign",
  "caRef": "root-sm2-default",
  "keyId": "app-user-42"
}
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `csr` | string | ✓ | PKCS#10 Base64(DER)，签名必须有效，支持 SM2(sm2p256v1)/RSA |
| `validityMonths` | int | ✓ | 有效期月数，1-36 |
| `certType` | string | | `sign`（默认）单签名证；`dual` 同时签发配对加密证 |
| `caRef` | string | | 指定 CA，缺省按 CSR 算法选默认根（SM2→root-sm2-default，RSA→root-rsa-default） |
| `keyId` | string | | 调用方自定义关联标识，原样存储可用于查询 |

> 证书主题（subject DN）**只取自 CSR**，不接受外部覆盖：CA 只按 RFC 5280 对编码做规范化
> （`C` 必须是两位字母、以 PrintableString 编码），字段与顺序保持 CSR 中的声明。
> 旧客户端如果仍传 `subject`，该字段会被忽略。

**响应 `201`**

```json
{
  "signCert": "<Base64 DER>",
  "signCertSn": "a3f2b1c4d5e6f7a8",
  "encCert": "<Base64 DER>",
  "encCertSn": "b4e3c2d1f0a9e8b7",
  "encKey": "<Base64 PKCS8 私钥>",
  "oldCertSn": null,
  "notBefore": "2026-12-10T14:20:50.112",
  "notAfter": "2027-12-10T14:20:50.112"
}
```

| 字段 | 说明 |
|---|---|
| `signCert` | 签名证书 Base64(DER) |
| `signCertSn` | 签名证书序列号（hex 小写） |
| `encCert` | 加密证书 Base64(DER)，`certType=sign` 时为 `null` |
| `encCertSn` | 加密证书序列号，`certType=sign` 时为 `null` |
| `encKey` | 加密私钥 Base64(PKCS8 DER)，`certType=sign` 时为 `null` |

**证书扩展规则**

| 扩展 | 签名证 | 加密证 |
|---|---|---|
| keyUsage | digitalSignature \| nonRepudiation | keyEncipherment \| dataEncipherment |
| basicConstraints | CA:false | CA:false |
| CRL Distribution Point | ✓ 指向 `/api/v1/cas/{caRef}/crl` | ✓ |

**curl 示例**

```bash
curl -X POST http://127.0.0.1:18081/api/v1/certs \
  -H "Content-Type: application/json" \
  -d '{
    "csr": "<Base64 P10>",
    "validityMonths": 12,
    "certType": "dual",
    "keyId": "user-001"
  }'
```

---

### 3.2 延期

```
POST /api/v1/certs/{sn}/extend
```

**请求体**

```json
{
  "validityMonths": 12,
  "csr": "<可选，新 Base64 P10>"
}
```

- `csr` 为空时：按登记库原主题+原公钥重新签发（双证书时配对加密证一并续期，加密私钥不变）
- `csr` 不为空时：按新 CSR 重签（可换公钥）
- 已吊销证书不可延期，返回 400

**响应 `200`**：同申请响应结构，`oldCertSn` = 被延期证书序列号。

---

### 3.3 变更

```
POST /api/v1/certs/{sn}/change
```

**请求体**

```json
{
  "csr": "<必填，新 Base64 P10>",
  "validityMonths": 12
}
```

- 旧签名证及其配对加密证自动吊销（原因：`superseded`）
- 双证书时为新签名证同时签发新加密证

**响应 `201`**：同申请响应结构，`oldCertSn` = 被变更旧证序列号。

---

### 3.4 补办

```
POST /api/v1/certs/{sn}/reissue
```

**请求体**

```json
{
  "csr": "<必填，新 Base64 P10>",
  "validityMonths": 12
}
```

与变更逻辑相同，吊销原因为 `keyCompromise`。

---

### 3.5 吊销

```
POST /api/v1/certs/{sn}/revoke
```

**请求体**

```json
{
  "reason": "keyCompromise",
  "revokePair": true
}
```

| 字段 | 说明 |
|---|---|
| `reason` | `keyCompromise`（密钥泄露）/ `superseded`（已被替代）/ `cessationOfOperation`（业务终止）/ `unspecified`（其他），默认 `unspecified` |
| `revokePair` | 是否同时吊销配对加密证，默认 `true` |

**响应 `200`**

```json
{
  "certSn": "a3f2b1c4d5e6f7a8",
  "revokedAt": "2026-12-10T14:22:35.067",
  "pairCertSn": "b4e3c2d1f0a9e8b7",
  "pairRevoked": true,
  "alreadyRevoked": false
}
```

> 幂等：已吊销证书重复调用返回 200，`alreadyRevoked=true`，不报错。

---

### 3.6 查询单张证书

```
GET /api/v1/certs/{sn}
```

**响应 `200`**

```json
{
  "certSn": "a3f2b1c4d5e6f7a8",
  "certType": "sign",
  "keyAlgo": "SM2",
  "subject": "O=MiniCA,CN=smoke-user",
  "notBefore": "2026-12-10T14:20:50",
  "notAfter": "2027-06-10T14:20:50",
  "status": "valid",
  "revokedAt": null,
  "revokeReason": null,
  "pairCertSn": "b4e3c2d1f0a9e8b7",
  "origin": "apply",
  "oldCertSn": null,
  "keyId": "user-001",
  "caRef": "root-sm2-default",
  "certPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
}
```

| status | 说明 |
|---|---|
| `valid` | 有效 |
| `revoked` | 已吊销 |
| `expired` | 已过期（`revokedAt` 为空但超过 `notAfter`） |

---

### 3.7 分页列表

```
GET /api/v1/certs?page=0&size=20&q=&type=&algo=&status=
```

| 参数 | 说明 |
|---|---|
| `page` | 页码（0起），默认 0 |
| `size` | 每页数量，默认 20，最大 100 |
| `q` | 模糊搜索（序列号/主题 DN） |
| `type` | `sign` / `enc`，不传=全部 |
| `algo` | `SM2` / `RSA`，不传=全部 |
| `status` | `valid` / `revoked` / `expired`，不传=全部 |

**响应 `200`**

```json
{
  "content": [ { ...证书对象（不含 certPem）... } ],
  "page": 0,
  "size": 20,
  "total": 42,
  "totalPages": 3
}
```

---

### 3.8 可用 CA 列表

```
GET /api/v1/cas
```

返回所有有私钥可签发的 CA（`has_key=true`）：

```json
[
  {
    "caRef": "root-sm2-default",
    "alias": "MiniCA SM2 默认根",
    "algo": "SM2",
    "subjectDn": "C=CN,O=MiniCA,OU=MiniCA,CN=MiniCA Root CA",
    "isDefault": true,
    "notBefore": "2026-12-10T14:20:50.112",
    "notAfter": "2036-12-10T14:20:50.112"
  },
  {
    "caRef": "root-rsa-default",
    "alias": "MiniCA RSA 默认根",
    "algo": "RSA",
    "subjectDn": "C=CN,O=MiniCA,OU=MiniCA,CN=MiniCA RSA Root CA",
    "isDefault": true,
    "notBefore": "2026-12-10T14:20:51.708",
    "notAfter": "2036-12-10T14:20:51.708"
  }
]
```

---

### 3.9 CA 证书 / CRL / 链

```
GET /api/v1/cas/{caRef}/cert   → PEM 文本（Content-Type: text/plain）
GET /api/v1/cas/{caRef}/crl    → CRL DER（Content-Type: application/pkix-crl）
GET /api/v1/cas/{caRef}/chain  → 证书链 PEM（MVP: 同 /cert，自签根无中间层）
```

`caRef` 从 `/api/v1/cas` 列表获取，默认值：`root-sm2-default`、`root-rsa-default`。

---

### 3.10 健康检查

```
GET /api/v1/health
→ { "status": "UP", "timestamp": "..." }
```

---

## 4. 典型集成流程

### 4.1 申请用户证书（单证）

```
1. 客户端生成 SM2 密钥对，生成 P10（PKCS#10）
2. 数字证书服务 → POST /api/v1/certs { csr, validityMonths:12, certType:"sign" }
3. 返回 signCert（Base64 DER）+ signCertSn
4. 下发 signCert 给客户端
```

### 4.2 申请双证书

```
1. 客户端生成签名密钥对，生成 P10
2. 数字证书服务 → POST /api/v1/certs { csr, validityMonths:12, certType:"dual" }
3. 返回 signCert + encCert + encKey（加密私钥，PKCS8 Base64）
4. 下发 signCert + encCert + encKey 给客户端
```

### 4.3 证书到期前延期

```
1. 数字证书服务 → POST /api/v1/certs/{oldSn}/extend { validityMonths:12 }
   （无需新 P10，MiniCA 用原主题+原公钥重签）
2. 返回新证书，oldCertSn = 旧序列号
3. 更新客户端证书
```

### 4.4 密钥泄露补办

```
1. 客户端重新生成密钥对，生成新 P10
2. 数字证书服务 → POST /api/v1/certs/{oldSn}/reissue { csr:新P10, validityMonths:12 }
3. 旧证书自动吊销（keyCompromise），CRL 立即更新
4. 返回新证书
```

---

## 5. 错误码速查

| HTTP | error | 常见原因 |
|---|---|---|
| 400 | `invalid_request` | CSR 签名无效；validity 越界(1-36)；已吊销证书延期/变更；算法与 CA 不匹配 |
| 404 | `not_found` | 序列号不存在 |
| 500 | `internal_error` | CA 私钥不可用；密钥库异常 |

---

## 6. 部署说明

```bash
# 启动（开箱即用，首次自动生成 SM2+RSA 双根 CA）
java -jar minica-1.0.0.jar

# 自定义配置
java -jar minica-1.0.0.jar \
  --server.port=18081 \
  --minica.db=/data/minica.db \
  --minica.keys=/data/minica-keys.p12 \
  --minica.key-password=强口令 \
  --minica.crl-base-url=http://内网IP:18081 \
  --minica.admin-username=admin \
  --minica.admin-password=强密码 \
  --minica.validity-max-months=36
```

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `server.port` | 18081 | 监听端口 |
| `minica.db` | minica.db | SQLite 数据库路径 |
| `minica.keys` | minica-keys.p12 | CA 密钥库 |
| `minica.key-password` | changeit | 密钥库口令（**必改**） |
| `minica.crl-base-url` | http://127.0.0.1:18081 | 写入证书 CRL DP 扩展的基地址 |
| `minica.admin-username` | admin | 管理端账号 |
| `minica.admin-password` | admin123 | 管理端密码（**必改**） |
| `minica.validity-max-months` | 36 | 最大有效期月数 |

---

## 7. 管理端

浏览器访问 `http://<host>:18081/admin/certs`，默认账号 `admin/admin123`（首次部署请修改）。

功能：证书列表/详情/吊销、CA 管理（CRL 下载/重建）、根证书生成/导入。

---

*文档版本：1.0.0（2026-12）*
