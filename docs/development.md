# MiniCA 开发文档 v4（全新项目）

> 定位：公司内部轻量级 CA 服务（MiniCA），作为「数字证书服务」（统一证书入口，已集成多家正式 CA）
> 的**内部测试上游**。全新项目，无历史包袱，部署完开箱即用。
>
> 已定决策：
> - 数据库：SQLite（WAL 模式）
> - 部署：单 JAR `java -jar`
> - 认证：管理端单用户登录（Session）；`/api/v1` 暂不鉴权（内网）
> - 集成方式：数字证书服务 → 同步 HTTP 调用 `/api/v1`
> - 前端：Thymeleaf + Tailwind CSS（新粗野主义 Neo-brutalism，必须美观）
> - **根证书生成/导入只走管理端页面，不提供 API**

---

## 1. 项目概览

```
D:\sdzmProject\minica
├── src/main/java/minica/
│   ├── MiniCaApplication.java        # 启动类
│   ├── config/                       # 配置、安全、拦截器
│   ├── domain/                       # 实体（Certificate, CaRoot, ...）
│   ├── repo/                          # SQLite 数据访问（JdbcTemplate）
│   ├── service/                       # CertService, CaService, CrlService, KeyService
│   ├── api/                           # /api/v1 REST（数字证书服务调用）
│   ├── admin/                         # 管理端控制器（页面 + 管理操作）
│   └── publish/                       # 匿名发布（CA 证书/CRL/链/health）
├── src/main/resources/
│   ├── application.yml
│   ├── templates/                     # Thymeleaf（Neo-brutalism）
│   └── static/                        # css/js（Tailwind 产物 + 少量原生 js）
└── minica.db                          # SQLite（运行时生成）
```

不迁移 test-ca 的任何数据与代码；`test-ca` 保留原样继续给 DSVS 联调用。

---

## 2. 数据模型（SQLite，WAL）

启动时自动建表（`schema.sql` 幂等执行）；首次启动自动生成默认 SM2 / RSA 两个自签根，开箱即用。

```sql
PRAGMA journal_mode = WAL;             -- 连接初始化时设置
PRAGMA busy_timeout = 5000;

-- 根/签发 CA
CREATE TABLE IF NOT EXISTS ca_root (
  ca_ref       TEXT PRIMARY KEY,       -- root-sm2-default / root-sm2-2 / root-imported-1
  alias        TEXT NOT NULL,
  algo         TEXT NOT NULL,          -- SM2 | RSA
  subject_dn   TEXT NOT NULL,
  source       TEXT NOT NULL,         -- generated | imported
  has_key      INTEGER NOT NULL DEFAULT 0,   -- 私钥是否在密钥库（导入根可无）
  is_default   INTEGER NOT NULL DEFAULT 0,   -- 该算法的默认签发 CA
  cert_der     BLOB NOT NULL,
  not_before   TEXT, not_after TEXT,
  created_at   TEXT NOT NULL
);

-- 证书登记（一张证一行；双证书 = sign + enc 两行互指）
CREATE TABLE IF NOT EXISTS certificate (
  cert_sn       TEXT PRIMARY KEY,     -- hex 小写
  cert_type     TEXT NOT NULL,        -- sign | enc
  key_algo      TEXT NOT NULL,        -- SM2 | RSA
  subject_dn    TEXT NOT NULL,
  ca_ref        TEXT NOT NULL,
  pair_cert_sn  TEXT,                 -- 配对证书
  enc_key_der   BLOB,                 -- 加密私钥 PKCS8（仅 sign 行，托管）
  key_id        TEXT,                 -- 调用方外部标识（可选）
  origin        TEXT NOT NULL,        -- apply | extend | change | reissue
  old_cert_sn   TEXT,
  not_before    TEXT NOT NULL, not_after TEXT NOT NULL,
  revoked_at    TEXT, revoke_reason TEXT,
  cert_der      BLOB NOT NULL,
  created_at    TEXT NOT NULL
);

-- CRL 状态
CREATE TABLE IF NOT EXISTS ca_state (
  ca_ref     TEXT PRIMARY KEY,
  crl_number INTEGER NOT NULL DEFAULT 0,
  crl_der    BLOB,                    -- 最近一次生成的 CRL
  updated_at TEXT NOT NULL
);

-- 管理员（单用户，首次启动若表空则用配置的账号密码建一条；密码 BCrypt）
CREATE TABLE IF NOT EXISTS admin_user (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
```

状态派生：`revoked_at != null → revoked`；`now > not_after → expired`；否则 `valid`。

---

## 3. 根证书管理（仅管理端，无 API）

### 3.1 概念

```
ca_root ─┬─ generated  本服务生成，有私钥，可签终端证书
         └─ imported
             ├─ 带私钥（上传 PKCS12 或 PEM证书+私钥）→ 可签终端证书
             └─ 仅证书 → 只作信任锚/链展示，不可签发
```

根直接签终端证书（不做独立中间 CA，YAGNI）。

### 3.2 管理端操作（`/admin/roots` 页面）

| 操作 | 说明 |
|---|---|
| **生成根** | 表单：别名、算法（SM2/RSA）、主题 DN、年限（默认 10 年）→ 生成密钥 + 自签 CA 证书（basicConstraints CA:true，keyUsage keyCertSign\|cRLSign），私钥入密钥库 |
| **导入根（带私钥）** | 上传 PKCS12（含口令）或 PEM（证书 + 私钥）；校验：证书解析 OK、是 CA、公私钥匹配 → `has_key=1` |
| **导入根（仅证书）** | 上传 PEM/DER；校验证书 + CA 标志 → `has_key=0`，仅信任锚 |
| **设为默认** | 每算法一个默认签发根；申请未指定 caRef 时按 P10 算法选默认根 |
| **导出** | 下载根证书 PEM |

密钥库：`minica-keys.p12`（口令可配），alias = ca_ref。默认根 `root-sm2-default` / `root-rsa-default` 首启生成。

---

## 4. `/api/v1` 标准接口（数字证书服务集成入口）

### 4.1 通用约定

- JSON `application/json;charset=UTF-8`；证书 = Base64(DER)；序列号 = hex 小写；暂不鉴权（内网）
- 错误体（HTTP 状态码语义化）：

```json
{ "error": "invalid_request", "message": "validityMonths must be 1-36", "timestamp": "..." }
```

| error | HTTP | 场景 |
|---|---|---|
| `invalid_request` | 400 | 参数错误（validity 越界、CSR 无效、算法与 CA 不匹配） |
| `not_found` | 404 | 序列号不存在 |
| `conflict` | 409 | 已吊销再延期/变更、重复吊销（幂等处理除外） |
| `internal_error` | 500 | 内部异常 |

### 4.2 接口一览

| 方法/路径 | 说明 |
|---|---|
| POST `/api/v1/certs` | 申请（单/双证） |
| POST `/api/v1/certs/{sn}/extend` | 延期 |
| POST `/api/v1/certs/{sn}/change` | 变更（新 CSR 必填，旧证 superseded） |
| POST `/api/v1/certs/{sn}/reissue` | 补办（新 CSR 必填，旧证 keyCompromise） |
| POST `/api/v1/certs/{sn}/revoke` | 吊销 |
| GET `/api/v1/certs/{sn}` | 详情 |
| GET `/api/v1/certs?page=&size=&q=&type=&status=` | 分页列表 |
| GET `/api/v1/cas` | 签发用 CA 列表（ca_ref、算法、默认标记、主题）——供调用方选 caRef |
| GET `/api/v1/cas/{caRef}/cert` | CA 证书 PEM |
| GET `/api/v1/cas/{caRef}/crl` | CRL（DER） |
| GET `/api/v1/cas/{caRef}/chain` | 证书链 PEM |
| GET `/api/v1/health` | 健康检查 |

### 4.3 请求/响应示例

**申请**

```
POST /api/v1/certs
{
  "csr": "<base64 PKCS#10>",        // 签名证 CSR，必填
  "validityMonths": 12,             // 1-36
  "certType": "dual",                // sign | dual，默认 sign
  "caRef": "root-sm2-default",       // 可选，缺省按 CSR 算法选默认根
  "subject": "CN=张三/O=测试",        // 可选，覆盖 CSR 主题
  "keyId": "app-user-42"             // 可选
}
→ 201
{
  "signCert": "<b64>", "signCertSn": "<hex>",
  "encCert":  "<b64>", "encCertSn":  "<hex>",   // dual
  "encKey":   "<b64 PKCS8>",                    // dual，托管加密私钥
  "notBefore": "...", "notAfter": "...",
  "caRef": "root-sm2-default"
}
```

**延期** `POST /api/v1/certs/{sn}/extend { "validityMonths": 12, "csr": "<可选>" }` → 200 响应同申请。
无 csr 时按登记库原主题+原公钥重签；dual 时配对加密证一起续（加密私钥不变）。

**变更/补办**（新 CSR 必填）

```
POST /api/v1/certs/{sn}/change  { "csr": "...", "validityMonths": 12 }
POST /api/v1/certs/{sn}/reissue { "csr": "...", "validityMonths": 12 }
→ 201 { 新证资源..., "oldCertSn": "<hex>" }
```
旧签名证及配对加密证自动吊销（change→superseded，reissue→keyCompromise）。

**吊销**

```
POST /api/v1/certs/{sn}/revoke { "reason": "keyCompromise", "revokePair": true }
→ 200 { "certSn": "...", "revokedAt": "...", "pairCertSn": "...", "pairRevoked": true }
```
幂等：重复吊销返回 200 + `alreadyRevoked: true`。

**详情**

```
GET /api/v1/certs/{sn} → 200
{
  "certSn": "...", "certType": "sign", "keyAlgo": "SM2",
  "subject": "...", "notBefore": "...", "notAfter": "...",
  "status": "valid", "revokedAt": null, "revokeReason": null,
  "pairCertSn": "...", "origin": "apply", "oldCertSn": null,
  "keyId": "app-user-42", "caRef": "root-sm2-default",
  "certPem": "-----BEGIN CERTIFICATE-----..."
}
```

### 4.4 证书模板

| 扩展 | 签名证 | 加密证 |
|---|---|---|
| basicConstraints CA:false | ✓ | ✓ |
| keyUsage | digitalSignature \| nonRepudiation | keyEncipherment \| dataEncipherment |
| SKI / AKI | ✓ | ✓ |
| CRL Distribution Point | ✓ | ✓（指向 `GET /api/v1/cas/{caRef}/crl` 地址） |

算法约束：SM2 证只能 SM2 根签（SM3withSM2），RSA 证只能 RSA 根签（SHA256withRSA），不匹配 400。

---

## 5. 吊销与 CRL

- 吊销写 `revoked_at/revoke_reason`，`revokePair` 默认 true 连配对证吊销；已吊销的证不能延期/变更。
- 每个根一份 CRL，吊销操作后即时重生成（`ca_state.crl_der` 缓存），`crlNumber` 持久化单调递增。
- CRL：`thisUpdate=生成时刻`，`nextUpdate=+7d`，含 AKI 与 CRLNumber 扩展，根私钥签名。

---

## 6. 管理端（Neo-brutalism，Tailwind CSS）

### 6.1 风格规范

Tailwind 用 `tailwindcss` CLI 预编译产物放入 `static/css`（构建脚本 `build-css.sh`/npm script，非运行时依赖）。
核心 token：

```
背景    #f5f1e8（米黄纸感）
主色    #ff5e00（橙） 蓝 #2563eb  绿 #16a34a  红 #dc2626  黄 #facc15
边框    border-[3px] border-black，一律硬边
阴影    shadow-[6px_6px_0_#111]（offset 硬投影，禁 blur）
圆角    rounded-none / rounded-sm（基本直角）
字体    标题 900 字重；等宽用于序列号/PEM
动效    hover:translate-x/y(-2px) + 阴影加深，200ms，无渐变无淡入
```

布局：**顶部粗 Tab 导航**（证书 / CA 管理 / 根证书），无侧边栏；内容区 Bento 卡片栅格。

### 6.2 页面

**登录 `/login`**：居中粗边卡片，黑底黄字大标题，输入框粗边，错误提示红色块。

**证书 `/admin/certs`**：
- 顶部 4 张统计卡：有效 / 已吊销 / 30 天内到期 / 总数
- 工具条：搜索（序列号/主题）、状态/类型/算法筛选、导出
- 粗边表格：序列号(等宽截断)、CN、算法、类型(双证/单证徽章)、有效期至、状态色块徽章、操作（详情/吊销）
- 吊销：全屏遮罩模态框，4 个原因码大按钮单选，红色确认块

**证书详情 `/admin/certs/{sn}`**：
- 两列标签卡片展示全部字段 + 配对证链接 + 原旧证链
- PEM 黑底绿字等宽块（一键复制）
- 状态徽章 + CRL 条目确认

**CA 管理 `/admin/cas`**：每根一卡（别名、算法、来源、主题、有效期进度条、CRL 编号与条目数、下载证书/CRL/链、设为默认）

**根证书 `/admin/roots`**：
- 根列表（同上卡片 + `has_key` 标记 + 移除）
- 生成根表单（粗边大表单）
- 导入根（文件上传：PKCS12+口令 / PEM+私钥 / 仅证书，三选一 tab 式切换）

### 6.3 认证

单用户登录：`admin_user` 表 BCrypt；登录成功建 Session（HttpOnly Cookie），`HandlerInterceptor` 拦 `/admin/**`（登录页与静态资源除外）。`/api/v1`、发布接口不拦。账号口令配置项首启落库。

---

## 7. 发布接口（匿名）

| 路径 | 内容 |
|---|---|
| `GET /health` | 健康检查 |
| `GET /api/v1/cas/{caRef}/cert` / `/crl` / `/chain` | CA 证书、CRL、链 |
| `GET /ca/{caRef}.crt`、`/ca/{caRef}.crl` | 便于浏览器直接访问的别名 |

---

## 8. 配置

```yaml
server:
  port: 18081

minica:
  db: minica.db
  keys: minica-keys.p12
  key-password: changeit          # 部署时改
  crl-base-url: http://127.0.0.1:18081   # 写入 CRL DP 扩展
  admin-username: admin
  admin-password: admin123       # 首启落库，之后以库为准
  validity-max-months: 36
  default-subject: C=CN,O=Zhuoma,OU=MiniCA,CN=MiniCA Default Root   # 默认根主题
```

---

## 9. 实施计划

| 阶段 | 内容 | 验证 |
|---|---|---|
| M1 骨架 | 新模块初始化、SQLite(WAL) + schema、首启生成默认双根、/health | mvn compile + 启动日志 |
| M2 核心 | 签发(单/双)、延期、CRL 生成、吊销（service 层） | JUnit 全覆盖 |
| M3 API | /api/v1 全套 + 错误模型 + 状态码 | curl 全链路自测 |
| M4 根管理 | 管理端根页面：生成/导入（带私钥/仅证书）/默认/导出 | openssl 验链 |
| M5 管理端 | 登录 + 证书列表/详情 + CA 页（Neo-brutalism, Tailwind） | 浏览器截图 |
| M6 收尾 | CRL DP 扩展、到期 WARN、README + **/api/v1 集成文档**（给数字证书服务） | 文档交付 |

M2/M3 顺序紧耦合；M4 依赖 M1；M5 依赖 M2-M4。

---

## 10. 风险

| 风险 | 对策 |
|---|---|
| SQLite 并发写 | WAL + busy_timeout + 单实例 synchronized 写 |
| API 无鉴权被误用 | 仅绑定内网；文档明示；后续可加 token |
| 导入根私钥泄露 | 管理端提供"移除私钥"；文档强调内网测试定位 |
| 首启生成的默认根口令弱 | 启动检测默认口令 WARN |

---

## 11. 交付物

1. `minica` 单 JAR（含管理端页面）
2. `/api/v1` 集成文档（M6，给数字证书服务对接用，含 curl 示例与错误码表）
3. README（部署说明）

---

*v4（2026-12）：全新项目定稿——SQLite WAL、单 JAR、管理端单用户登录、API 无鉴权、Thymeleaf+Tailwind Neo-brutalism、根管理仅管理端。*
