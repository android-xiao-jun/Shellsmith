# 业务后端授权与风险撤销接入交付

更新日期：2026-11-25。交付对象为业务后端开发者。优先接入现有网关与业务授权中间件；保留现有业务 URL 和登录体系。本文不会要求在 APK 中新增共享签名秘密。

## 本次交付边界

| 能力 | 当前状态 | 后端需要处理 |
| --- | --- | --- |
| BYOS 安装批准、取钥、撤销 | 密钥服务已有协议；本工程已完成隔离联调 | 沿用现有配置，不把构建 API key 发给业务客户端 |
| 网关 JWT 校验、可信会话绑定、风险准入、撤销投递 | 独立网关控制服务已有实现；是否对具体业务生效取决于配置及发布 | 登记业务发行方、项目、来源和撤销接收地址，完成测试后发布 |
| 业务资源归属、会员资格、额度、计费和任务幂等 | 由业务服务决定 | 在现有接口的服务端事务内实现，不能以客户端返回值为准 |
| 登录账号与安装的持钥证明 | 设备批准 BYOS 已提供独立用途的业务登录证明 API | 按 [安装证明契约](business-authorization-integration.md#安装持钥证明) 接入挑战、权威批准核对与事务防重放，禁止只收一个安装 ID 就绑定 |
| 任意业务请求自动注入证明 | 本工程没有自动改写业务 HTTP 请求 | 业务应用按实际登录/请求 SDK 接入；本文的业务示例不代表已上线接口 |

期望行为是：即使客户端的“允许使用”被 Hook 成 `true`，服务端仍根据可信账号、当前权限及资源归属拒绝操作。安装持钥证明和风险信号都不能证明客户端绝对未被 Hook。已取得密钥并载入的本地代码，也不能靠远程撤销立即从进程内消失。

## 推荐接入顺序

1. 先给实际的高价值写接口加服务端权限和资源归属检查，例如云端转写、导出、付费任务。单纯把原有请求签名函数虚拟化，不能代替这些检查。
2. 接入下面的撤销回调，使业务自己的会话/安装状态可以被撤销。关闭绕过网关直连上游的网络路径。
3. 在已有可信登录设备证明的前提下，把登录会话绑定到安装，开启网关 `jwt` + `risk_check`。不具备可信证明时，保持这项验收未完成，不能降级成自报 ID。
4. 完成并发、撤销、断网和越权验收后，按现有网关预览、审批、发布流程切流。

```mermaid
sequenceDiagram
    participant A as 业务应用
    participant G as 现有网关
    participant B as 业务后端
    participant K as BYOS/控制服务
    A->>G: 现有业务请求与访问令牌
    G->>K: 校验 JWT、会话绑定与安装当前风险
    K-->>G: 准入或拒绝
    G->>B: 准入的请求
    B->>B: 校验账号、资源归属、当前权限与额度
    B-->>A: 已提交的业务结果
    K->>B: 签名撤销回调
    B->>B: 同事务更新状态、版本和幂等记录
    B-->>K: 持久确认
```

## 沿用现有网关协议

对应后端工程为独立的 `shellsmith-key-server` 仓库。实现和完整部署文档位于：

| 文件 | 用途 |
| --- | --- |
| `docs/gateway-control.md`、`docs/gateway-base-configuration.md` | 部署、认证模板、风险绑定、投递配置 |
| `app/api/gateway_integration.py` | `/integrations/{source}/bind`、风险准入和 JWT 校验 |
| `app/security/gateway.py` | `sign_request` / `verify_request`，桥接签名的唯一实现参考 |
| `app/services/gateway_worker.py` | 外部撤销投递与确认规则 |
| `app/services/risk_delivery.py` | BYOS 状态版本、outbox 与心跳 |
| `scripts/gateway-identity-fixture.py` | 仅限测试的回调样例，不能直接用作生产账号服务 |

业务访问令牌由业务现有登录服务签发，网关配置固定的 `issuer`、`audience`、RS256/ES256 及公钥/JWKS。风险准入要求 JWT 有可信的 `sub` 和 `sid`（可配置 `session_claim`）。令牌有效期受网关 `max_token_ttl` 限制，签发端与网关应一致配置。

启用 `risk_check` 后，控制服务查询完整安装身份及心跳新鲜度。授权尚未同步或心跳过期返回 `503 AUTHORIZATION_STALE`；已撤销安装返回 `403 INSTALLATION_RESTRICTED`。默认新鲜度窗口 60 秒，配置范围 5～300 秒。这个窗口及投递耗时是真实撤销延迟的一部分，不能宣传成瞬时全局撤销。

`/integrations/*`、`/authorize/*` 和管理 `/v1/*` 只走受限管理网络，不能直接向移动端公开。业务上游只允许已登记网关通过防火墙或 mTLS 访问；转发的身份头必须覆盖客户端原值，业务不得信任任意公网调用传来的 `X-Gateway-*`。

### 可信登录会话绑定

**调用方为可信业务后端，接收方为独立网关控制服务。** 后端必须先验证账号登录，并验证与该会话关联的安装确实持有已登记安装私钥。公钥、安装 ID、客户端“已取钥”标记、APK 包内 HMAC 结果，都不能单独完成此验证。

现有 BYOS 挑战/签名的用途限定于取钥或风险事件，不能重放成业务登录证明。若已有 OAuth 的 DPoP 或其他登录设备证明，可复用其经过验证的持钥身份，再核对是否就是该 BYOS 安装公钥；新生成的另一把密钥不能仅凭客户端声明与 BYOS 身份等同。DPoP 的 `jkt` 与 BYOS 的 DER SPKI SHA-256 安装标识计算方式不同，应核对同一公钥的两种表示，不能直接比较这两个字符串。设备批准 BYOS 现在提供 `MocikaInstallationProof.createBusinessLoginProof`，详见 [安装证明契约](business-authorization-integration.md#安装持钥证明)。该 API 复用已登记的安装密钥；业务后端完成验签、当前批准核对和事务内消费挑战之前，不签发安装绑定会话。

验证完成后，由后端调用已有接口：

```http
POST /integrations/business-login/bind
Content-Type: application/json
X-Gateway-Assertion: <由可信后端签署>
```

```json
{
  "project": "recorder",
  "environment": "test",
  "application_id": "已登记的BYOS应用标识",
  "installation_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "cert_sha256": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
  "subject": "由登录服务确认的用户标识",
  "session_id": "由登录服务生成的不可猜测会话标识",
  "expires_at": "2026-11-25T00:00:00Z"
}
```

以上身份值和时间仅为格式示例；线上使用真实的服务器记录，过期时间必须在当前时间之后且不超过 30 天，并且不应长于业务会话期限。`installation_id` 是 64 位小写十六进制，`cert_sha256` 是 64 位大写十六进制，`subject/session_id` 各 1～256 字符。

登记 `integration_sources.business-login`，只赋予 `bind` 权限，限制项目和应用；BYOS 的 `risk/heartbeat` 使用各自来源和秘密。该安装必须先从 BYOS 同步权威授权状态；没有状态或处于限制时绑定返回 `403 INSTALLATION_RESTRICTED`。不能由登录服务伪造 `restore` 来补齐状态。同一 `sid` 不可改绑其他用户或安装，冲突返回 `409 BINDING_IMMUTABLE`。绑定成功返回 `{"bound":true,"authorization_version":整数}`，随后使用同一 `sub/sid` 的业务 JWT。

## 业务后端实现撤销接收接口

**这是业务后端需要新增或适配的接口，协议与现有网关投递器保持一致。** 配置 `revocation_targets.<目标标识>` 的 URL、项目范围及独立 32 字节秘密文件。部署时使用受限 HTTPS origin，例如 `https://业务回调主机`，不带路径前缀、查询参数或片段；发送端固定追加并签署 `/v1/revocations`，不跟随重定向。

```http
POST /v1/revocations
Content-Type: application/json
X-Gateway-Assertion: <正文.签名>
```

```json
{
  "idempotency_key": "由网关生成的去重摘要",
  "event": {
    "project": "recorder",
    "environment": "test",
    "application_id": "已登记的BYOS应用标识",
    "installation_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "cert_sha256": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
    "version": 12,
    "action": "revoke",
    "event_id": "device-示例-12",
    "reason": "BYOS 设备授权状态变更",
    "expires_at": null
  }
}
```

接收端依次执行：

1. 限制请求大小（建议 16 KiB）、读取超时、方法和路径；严格解析 JSON，拒绝重复字段、未知字段、布尔类型的版本号及无效身份。配置项目/环境/应用允许范围。
2. 验证下面的桥接签名与来源，用数据库唯一约束持久消费 nonce。重试会有新 nonce，业务幂等键保持不变。
3. 在业务数据库事务内锁定完整身份 `(project, environment, application_id, cert_sha256, installation_id)` 的状态行。新版本才覆盖旧版本；同版本内容不同返回 `409`，旧版本不能覆盖新版本。将事件摘要、版本和处置幂等记录持久化；幂等唯一范围为 `(已验证来源, project, environment, idempotency_key)`。现有投递摘要不含项目/环境，同一安装事件发往多个环境时不能使用全局幂等键误合并。
4. `revoke` / `restrict` 使关联业务会话不能发起后续关键操作；业务写事务也检查该状态。`restore` 只恢复该安装风险状态，不能复活已退出会话、过期会员或其他原因封禁的账号。`restrict` 到期不自行放行，等待 BYOS 新版本 `restore`；已过期的 `restore.expires_at` 不允许访问。
5. 同事务提交状态、会话版本/限制及接收记录后才确认。失败回滚并返回非 200；不能先响应再异步落库。

成功响应必须为 HTTP 200：

```json
{"confirmed":true,"idempotency_key":"与请求完全相同","version":12}
```

`version` 为该完整身份已持久化的整数版本，必须至少等于收到的版本；旧事件的重试可确认更高的已提交版本。同一幂等范围内的键不得对应不同事件。仅返回 `200` 或 `{"ok":true}` 不会被投递器视为确认。存储故障返回 `503`，签名错误返回 `401`，范围越权返回 `403`，结构错误返回 `400`，版本内容冲突返回 `409`；错误响应不包含秘密。

### 两类接口共用的桥接签名

沿用服务端 `app/security/gateway.py`，不改变协议。秘密只保存在可信后端和相应接收方，不下发 APK，也不能使用 IKM、构建 API key 或业务登录密码替代。

```text
声明 = {sub, aud, iat, nonce, method, path, body}
编码正文 = Base64URL无填充(UTF-8规范JSON声明)
签名 = Base64URL无填充(HMAC-SHA256(
  独立32字节秘密,
  UTF-8("shellsmith-gateway-bridge-v1") + 单个零字节 + ASCII(编码正文)
))
X-Gateway-Assertion = 编码正文 + "." + 签名
```

| 声明 | 校验规则 |
| --- | --- |
| `sub` | 绑定请求为 `integration:business-login`；撤销回调为 `gateway:<已登记目标标识>`，精确匹配配置 |
| `aud` | 固定 `shellsmith-gateway-control`，包括撤销回调也使用此值 |
| `iat` | Unix 秒整数，不能为布尔值，与服务端当前时间差不超过 30 秒 |
| `nonce` | 每次发送重新生成的 16 字节随机值，编码为 32 位小写十六进制；按来源持久防重放，至少保留 90 秒 |
| `method` | 精确匹配 `POST` |
| `path` | 接收服务看到的完整协议路径；绑定为 `/integrations/business-login/bind`，撤销为 `/v1/revocations`；这两类调用不使用查询参数。代理不得擅自改写签名路径 |
| `body` | HTTP **原始正文字节**的 SHA-256 小写十六进制；不能解析后重新序列化再计算 |

规范 JSON 使用 `sort_keys=True, separators=(",", ":")` 的紧凑排序形式；声明字段为 ASCII。校验原始编码正文的 HMAC，使用常量时间比较，严格限制编码和字段。业务后端可以复用参考实现的算法；防重放持久表使用业务自己的存储，不能跨服务共用进程内集合。时钟需同步，拒绝缺失或重复的签名头。

## 在现有业务接口内补齐授权

以下以 `POST /v1/recordings/{recording_id}/transcriptions` 为**业务适配示例**，保留你后端真实的路由即可。本加固工具没有上线该接口。

```http
Authorization: Bearer <现有业务访问令牌>
Idempotency-Key: <客户端为一次操作生成的随机标识>
Content-Type: application/json

{"language":"auto"}
```

| 检查点 | 服务端处理 |
| --- | --- |
| 身份与会话 | 验证令牌签名、发行方、受众、期限及当前会话/账号版本；从可信身份取得租户和用户，不接收正文中的用户或租户作为授权依据 |
| 资源归属 | 查询条件同时包含租户、用户及录音 ID；越权或不存在均返回 404。GET 任务结果、下载和重试接口同样检查归属 |
| 资格与费用 | 从服务端会员、授权、额度及已验证媒体元数据计算；忽略客户端 `allow/isVip/price/duration`，最好通过严格 schema 直接拒绝这些未知字段 |
| 输入 | 此示例只允许 `language=auto/zh/en`，请求体最多 4 KiB，拒绝重复字段、未知字段、额外查询参数和非 identity 内容编码 |
| 幂等 | `Idempotency-Key` 是业务约定的头；没有既有约定时，本示例固定使用 24 随机字节的无填充 Base64URL，服务端只接受单个匹配 `[A-Za-z0-9_-]{32}` 的值。唯一范围为租户、用户、动作和键；同键不同请求返回 409；相同请求返回原任务，不再次扣额 |
| 并发 | 在同一数据库事务中锁定当前账号/安装状态和额度，创建任务、额度流水、幂等记录及 outbox；并发重试仍只能扣一次。锁顺序与撤销回调保持一致 |
| 外部副作用 | 事务提交后由既有任务队列/outbox 调用转写服务；使用任务 ID 作为供应商幂等键。超时先查询结果，不盲目再次计费；不在数据库事务中等待外网请求 |

请求指纹可直接使用既有幂等中间件；没有时，对 `[HTTP方法, 服务端路由标识, 资源ID, SHA256(原始UTF-8正文)]` 的紧凑 JSON 求 SHA-256。使用数组编码防止字段拼接歧义；同一幂等请求重试需重用原始正文。幂等记录保留时间要覆盖客户端重试窗口与任务执行期，清理后不能承诺仍可识别历史重放。

返回已有任务前仍检查当前身份、会话及读取权限；被撤销用户不能靠旧幂等键读取结果。新建任务在提交后返回 `202` 和任务 ID；同一请求重复返回同一个 ID；幂等冲突 `409`、凭据失效 `401`、当前权限不足 `403`、依赖状态未知 `503`。日志只记录请求 ID、脱敏主体、动作、结果、策略版本和耗时，禁止记录 Authorization、IKM、共享秘密或原始录音。

网关准入与业务提交之间仍可能发生撤销。要保证“撤销事务先提交，后续业务写入必拒绝”，业务撤销与业务写操作必须在同一权威存储、同一状态行上协调锁或版本。跨服务异步投递只能承诺经过测量的撤销窗口。高价值操作的授权依赖不可用时拒绝并返回 503，不使用客户端缓存的允许状态兜底。

## 后端完成后按此验收

| 用例 | 必须得到的结果 |
| --- | --- |
| Hook 客户端允许判断、去除客户端签名 | 无服务端资格时仍拒绝，额度不变 |
| 替换用户、租户、录音/任务 ID | 无权资源 404，无越权读取或副作用 |
| 伪造安装 ID、公钥或 `X-Gateway-*` | 不能建立可信绑定，也不能绕过网关直连上游 |
| 未绑定/待批准安装、重绑其他安装 | 拒绝；不能由业务后端伪造风险恢复 |
| 同一请求并发提交 20 次 | 一个任务、一笔扣额；相同幂等键不同正文为 409 |
| 签名原始正文修改、过期、nonce 重放 | 拒绝；不更改业务授权状态 |
| 撤销回调重复、乱序、同版本改内容 | 幂等确认、保持最高版本、冲突拒绝 |
| 接收端写库失败或进程中断 | 没有持久提交就不确认；重试可完成一次处置 |
| 新版本撤销后收到旧恢复；临时限制到期 | 旧版本不覆盖；限制不能自行到期放行 |
| 退出登录/会员过期后收到安装 restore | 账号和业务权限不被复活 |
| 心跳失联、投递积压、授权服务不可达 | 受保护路由拒绝，不绕过校验 |
| 撤销与业务写入并发 | 符合已声明的事务顺序和撤销窗口，已扣费任务有明确取消/退款规则 |

每项保留测试时间、环境、请求 ID、预期/实际状态码、任务与额度变化、授权版本及脱敏日志。测试身份与正式账号分开。本文是可实现的交付契约，业务接入和上述验收完成前，不能标记为“业务后端闭环已完成”。

参考：[OWASP 对象级授权要求](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)、[OAuth DPoP 的适用范围](https://www.rfc-editor.org/rfc/rfc9449.html)。DPoP 约束令牌的持有者，不替代资源归属检查或证明进程未被 Hook。

## 安装持钥证明

日期：2026-11-25。业务后端由接入方实现；本文提供客户端 API、签名契约及后端验签参考，没有部署新的业务接口。

### 客户端接入

设备批准 BYOS 资源提供以下稳定入口，复用该安装已经登记的 Android Keystore P-256 密钥：

```java
String proof = MocikaInstallationProof.createBusinessLoginProof(context, challengeJson);
```

使用构建输出 `shield-stub/build/outputs/resources/mocika-play-delivery-api.jar` 作为 `compileOnly`，不要把占位类打进业务 APK；实际实现由加固时的设备批准 BYOS Runtime 注入。在工作线程、原有登录流程中调用，再通过 HTTPS 将证明和账号登录材料提交给业务后端。API 不发起业务网络请求、不接收账号密码、不自动改写 HTTP；普通离线包和 Play Integrity 资源不提供此入口。未加固开发包也没有实现，只在已启用设备批准 BYOS 的构建路径调用；开发/其他模式需以构建配置隔离，不能把类缺失视为证明成功。`B01` 表示本地风险/远程撤销阻止操作，`B02` 表示挑战或签名失败，不得以自报安装 ID 降级放行。

### 服务端发挑战

以下路由为建议，接入方可沿用已有登录接口。未接入前不能标记账号绑定验收完成。

| 接口 | 实现要求 |
| --- | --- |
| `POST /v1/login/attempts` | 建立不可猜测 `attempt_id`，保存账号登录上下文、项目/环境/BYOS 应用、预期端点/受众/包名/证书、挑战和过期时间；限制频率。返回下述六个字段 |
| `POST /v1/login/attempts/{attempt_id}/complete` | 接收原有账号凭据及 `installation_proof`，完成账号认证，按保存的尝试及权威批准记录验签；在事务内一次性消费挑战并创建绑定会话 |

```json
{
  "version": 1,
  "audience": "https://business.example",
  "attempt_id": "服务端生成的16至128位Base64URL标识",
  "nonce": "服务端32随机字节的43位无填充Base64URL",
  "issued_at": 1795564800,
  "expires_at": 1795564860
}
```

时间为 Unix 秒整数，不能是布尔、浮点或字符串；示例时间需要替换成当前时间。只接受六个字段。有效期为 1～120 秒，签名时尚未过期，签发时间最多比设备当前时间快 30 秒。`audience` 必须是预先配置的 ASCII HTTPS origin，不带路径、尾部 `/`、查询、片段、用户信息；端口若存在须在 1～65535。设备检查不能代替后端按服务端时间检查。

挑战绑定服务端登录尝试。账号、租户、项目、环境及 BYOS 应用标识由尝试记录和可信服务配置确定，不能从客户端证明推导或允许客户端覆盖。

### 返回证明与签名

返回 JSON 恰好包含十四个字段；接收端拒绝重复字段、未知字段及超过 8 KiB 的证明。

| 字段 | 内容 |
| --- | --- |
| `version` | 整数 `1` |
| `purpose` | 固定 `shellsmith-business-login-v1` |
| `byos_endpoint` | 运行时 HTTPS 取钥端点，删除尾部 `/`；精确匹配服务端配置 |
| `audience`、`attempt_id`、`nonce`、`issued_at`、`expires_at` | 与服务端保存的挑战完全一致 |
| `package_name`、`certificate_sha256` | 当前包名及 64 位大写十六进制证书 SHA-256；匹配服务端该应用的固定值 |
| `installation_id` | DER SPKI 公钥字节 SHA-256 的 64 位小写十六进制 |
| `public_key` | DER SPKI 的标准 Base64，包含规范填充 |
| `signature_algorithm` | 固定 `ECDSA_P256_SHA256_DER` |
| `signature` | 下述规范串的 `SHA256withECDSA` 签名，ASN.1 DER 字节的标准 Base64 |

签名字节为以下十一行 UTF-8 文本，行间单个 LF，末尾没有 LF；字段名代表其实际值：

```text
shellsmith-business-login-v1
byos_endpoint
audience
attempt_id
nonce
issued_at 的十进制整数
expires_at 的十进制整数
package_name
certificate_sha256
installation_id
public_key
```

执行一次 SHA-256 后 ECDSA P-256 验签；不能再次预哈希，也不能当作 JWS 的 64 字节 `R||S`。用途前缀与 BYOS 取钥/风险证明分离，取钥响应不能作为业务登录证明。

### 后端验证与事务

参考实现：[verify_business_login_proof.py](../examples/verify_business_login_proof.py)。它依赖常用 `cryptography`，作为接入代码示例，本工程没有新增产品依赖。顺序如下：

1. 读取服务端保存且未消费的登录尝试，完成账号认证。应用、证书、端点、受众及时间使用服务端配置和存储值。
2. 在正确项目、环境、BYOS 应用及证书范围内，从权威状态取得**当前已批准**的安装 ID 和公钥。证明中的公钥只用于核对，不能自行注册或自动批准。待批准、撤销、限制、同步未知或心跳过期不能建立受保护会话。
3. 调用 `verify_business_login_proof(proof_json, attempt, approved_installation_id, now, approved_spki_der)`。`attempt` 为服务端保存的 `byos_endpoint/audience/attempt_id/nonce/issued_at/expires_at/package_name/certificate_sha256`；批准参数必须来自步骤 2，不能从证明复制。优先同时传批准 SPKI 字节。
4. 在事务内锁定登录尝试和当前安装/账号状态，复查时限、批准/风险及账号有效性，原子消费 nonce，创建绑定用户、安装和 `sid` 的会话。数据库唯一约束/条件更新保证并发最多成功一次，失败回滚；不能只用进程缓存防重放。
5. 按 [业务授权接入文档](business-authorization-integration.md) 由可信后端登记绑定，再签发业务令牌。跨服务使用已有 outbox/重试与固定 `sid`；绑定成功之前不签发能绕过安装准入的受保护会话。重试不得改绑用户或安装。

验签函数只返回已核对的安装 ID，不执行账号认证、批准查询、nonce 消费、会话签发和网关绑定。挑战创建/完成需有限流、大小限制、清理期限及失败审计；日志不记录账号凭据、令牌或原始证明。时钟偏差应报错并修正时间，不能无限延长挑战。

### 最小验收与边界

```sh
python3 tests/scripts/check-business-login-proof.py
# 可追加 Java 单测或设备导出的公开证明，验证跨语言互通：
python3 tests/scripts/check-business-login-proof.py /绝对路径/proof.json
```

后端另需验证：错误账号、待批准/撤销安装、替换公钥/证书/受众/端点、挑战篡改、过期及同一挑战并发完成只有一次成功。网关、业务资源归属、额度、撤销窗口继续按主接入文档验收。

参考事务实现与测试：`docs/examples/business_login_reference.py` 使用 SQLite `BEGIN IMMEDIATE`、唯一约束和版本字段演示挑战一次性消费、并发完成至多一次、安装绑定会话、撤销/限制/恢复及幂等重试。`tests/scripts/check-business-login-transaction.py` 覆盖正常完成、篡改、重放、并发、撤销后拒绝、旧 restore 不覆盖、restore 不复活旧会话和同幂等键冲突；追加 `--device-proof target/coverage-proof-20261125/proof-diagnostic/device-proof.json` 可用设备导出的公开证明跑同一事务。参考实现不是业务后端，接入方必须在自己的数据库事务、批准数据源、账号认证和网关中实现同等约束。

此 API 证明使用了已登记安装私钥，不能证明进程未被 Hook，不能代替硬件认证或逐请求 DPoP，不能让已有 Bearer 令牌变成不可转移令牌。Keystore 私钥不经本 API 导出，但受控进程仍可能调用密钥；硬件支持须按设备证据判断。参见 [Android Keystore 安全边界](https://developer.android.com/privacy-and-security/keystore)。
