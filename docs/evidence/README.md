# 安全证据与验证

本文件记录当前证据范围、判定标准和复现入口。`baseline` 表示有有限基线，`verified` 必须绑定实际构建与声明范围，`unverified` 表示缺原始产物、设备或外部环境。工具报错、字节变化和应用能启动均不能单独作为保护有效的证据。

## 信任边界

| 边界 | 资产与限制 |
|---|---|
| 构建与分发 | 原件、Packer/Stub、证书、CI 与更新密钥；构建链被控制则产物不可信，upload key 不等于 Play 最终签名 |
| APK | DEX/PVM2/资源/SO；DEXB v6 的包内材料不是秘密，可离线恢复 IKM |
| 设备 | Keystore/Keychain、私有目录、进程内存；Root、Hook 或已授权进程仍可能读取明文或调用密钥 |
| 网络 | 验证 TLS、身份、挑战与请求绑定；客户端自报状态和时间不能替代服务端校验 |
| 服务端 | 授权、数据库、主密钥/KMS/HSM、审计；服务端被控制后客户端不能保证 IKM 机密性 |

## 攻击与验证范围

静态链覆盖载荷识别、v6 恢复、PVM2 跳板/镜像还原、跨构建规则复用、Native 解密和语义对照；运行链覆盖签名修改、加载 Hook、文件缓存及内存采样。取钥链覆盖未批准设备、签名/证书/用途替换、挑战重放、撤销竞态、轮换恢复、Play 策略与依赖故障。每个边界都有正常和负面用例，记录前提、预期拒绝位置、实际结果与产物摘要。

## Chain A：静态恢复

Chain A 状态：`baseline`。

既有样本证明 v6 可离线恢复，镜像/Opcode 变化不等于恢复器无法复用；必保方法核验与总方法覆盖分别报告。过去的 smoke、路由和本地 AAB 运行结果只对当时样本成立，不复制为当前构建的覆盖率。

Chain A 未验证：当前业务构建的完整语义恢复成本、跨设备/ROM/ABI 等价、运行时明文窗口和完整性能预算。Play 分发及延迟模块生命周期不能由本地 bundletool 结构验证代替。

## Chain B：取钥授权

Chain B 状态：`baseline`。

固定向量、客户端拒绝路径及协议软件回归不能替代真实部署。BYOS 同一产物各设备最终使用共享 IKM，撤销只限制后续授权；设备批准签名不是硬件证明，也不能防已授权进程提取内存。Play 服务不可用时不回退设备批准。

Chain B 未验证：真实 KMS/HSM/Play 生产链、多实例限流、备份恢复、取钥与撤销竞态及已授权设备提取的定量边界。缺少这些证据时不扩大支持承诺。

## 度量与判定

每个数字绑定输入/最终产物哈希、脚本版本、环境和时间，保留失败及中断。必保方法需全部通过，选中方法覆盖、指令字节覆盖与必保覆盖分开；记录恢复步骤/耗时、跨构建复用、磁盘/内存明文窗口、启动中位数/P95 和 PSS。预算在测量前约定，不能事后改阈值。

## 验证要求

| 检查 | 失败条件 |
|---|---|
| 清单与最终产物 | 来源、哈希或绑定关系缺失 |
| 方法与业务语义 | 任一必保未核验，或对照结果/异常出现不可接受差异 |
| 明文与恢复成本 | 无采样却声称无暴露，或把工具错误算作阻断 |
| 性能 | 超出预先声明的预算，隐藏失败/温控/无结果样本 |
| 批准、撤销与重放 | 未批准/撤销设备仍获新授权，或同挑战并发成功超过一次 |
| 协议与证明 | 篡改、未知字段、错误用途/证书/端点未被预期层拒绝 |
| 轮换、备份与故障 | 旧产物不可解封，日志泄漏，依赖失败时未按策略拒绝 |

恢复成本未提高、语义差异不可接受或性能失守时停止扩大相应能力；未验证项必须保留在发布说明。

## 运行入口

```bash
# 采集原始产物清单
python3 scripts/evidence/collect_artifacts.py \
  --input target/sample/input.apk \
  --input target/sample/protected.apk \
  --output docs/evidence/artifacts

# 运行一个可重复的恢复/工具命令并记录耗时
python3 scripts/evidence/recovery_benchmark.py \
  --name pvm2-art \
  --command "python3 tests/scripts/check-pvm2-art.py --min-api 26 --output target/evidence/pvm2-art" \
  --output docs/evidence/artifacts/pvm2-art-benchmark.json

# 单台 Android 设备安装/启动/PSS/日志/私有目录采样
python3 scripts/evidence/device_acceptance.py \
  --serial <serial> --apk <signed.apk> \
  --package <package> --activity .MainActivity \
  --output docs/evidence/artifacts/device-<serial>.json

# BYOS 协议负面探测（需要测试 endpoint）
python3 scripts/evidence/byos_probe.py \
  --base-url https://keys.example.com \
  --output docs/evidence/artifacts/byos-probe.json

# AAB 本地 bundletool 验证（不代表 Play 分发）
bash scripts/evidence/aab_local_verify.sh \
  --bundle protected.aab --device <serial> --package <package> \
  --ks upload.p12 --ks-key-alias upload --ks-pass-env UPLOAD_KS_PASS

# 检查证据结构是否满足发布候选基线
bash scripts/check-evidence-ready.sh --baseline
```

## 静态恢复回归


需要 JDK 17、兼容的 Node 22.19 以上版本、本地 zstd、已构建的配套打包器及壳。研究工具安装到隔离目录，不运行 `rea setup`，不修改个人代理配置：

```bash
npm install --prefix target/rea-resilience/tooling --ignore-scripts --omit=optional \
  --no-audit --no-fund --registry=https://registry.npmjs.org rea-agents@6.7.0
```

按 [REA 的 Android 指南](https://github.com/morluto/rea/blob/rea-agents-6.7.0/docs/android-analysis.md) 下载 `jadx-headless-mcp-0.7.1-all.jar`。脚本强制验证 SHA-256 为 `6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75`。

```bash
make build-stub
make build-cli
python3 tests/scripts/check-pvm2-art.py --min-api 26 --output target/rea-art
python3 tests/scripts/check-rea-resilience.py \
  --rea target/rea-resilience/tooling/node_modules/rea-agents/scripts/rea.mjs \
  --jadx-jar target/rea-resilience/jadx-headless-mcp-0.7.1-all.jar \
  --input-apk target/rea-art/input.apk \
  --protected-apk target/rea-art/protected-signed.apk \
  --report target/rea-art/protected-signed.apk.protection.json \
  --output target/rea-check \
  --class-query CompatibilityActivity \
  --method 'dev.mocika.shield.pvm2regression.CompatibilityActivity.RulesView#text' \
  --method 'dev.mocika.shield.pvm2regression.CompatibilityActivity.RulesView#nested' \
  --method 'dev.mocika.shield.pvm2regression.CompatibilityActivity.RulesView#calls' \
  --require-private-diagnostics
```

`--output` 必须不存在，以防覆盖历史证据。检查其他授权项目时显式指定对应输入、产物、报告与无重载的抽样方法；不能把本样本覆盖率套用到其他 APK。

## 发布门禁

`bash scripts/check-evidence-ready.sh --baseline` 检查本说明、采集脚本、A/B 未验证范围和失败条件。`--strict` 还要求非空 `artifacts/manifest.json`、合法文件摘要与 A/B 各自明确的 `verified` 状态。结构检查不代替设备执行和人工证据评审；当前基线不能自动作为严格发布通过。
