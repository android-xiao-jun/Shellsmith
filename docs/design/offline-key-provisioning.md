# USB 受控预置的离线取钥

适用于不接入后端、但要求仅凭 APK 不能恢复解密密钥的受控设备。每台设备首次安装和更新到新构建时，都需要管理员通过已授权 USB 配置对应构建的密钥；设备需为 Android 6.0/API 23 或以上。

## 构建与安装

先构建 Runtime 和 CLI，然后在 APK 加固时添加：

```sh
target/release/shield protect -i original.apk -o protected-unsigned.apk \
  --resources shield-stub/build/outputs/resources/resources.zip \
  --offline-key-output /安全目录/device-key.private.json
```

保留原有的保护、方法选择及签名参数。GUI 的 APK 保护高级设置中也提供“USB 离线预置密钥记录”路径。该模式不能与 BYOS 或服务端资源组授权混用。

输出的 APK 使用既有 DEXB v7 的外部取钥载荷，每次构建使用独立随机 IKM；`https://offline.shellsmith.invalid` 是本地取钥标记，不访问网络。密钥记录包含目标包名、最终签名证书、构建令牌和 IKM，权限在 Unix 上为 0600，拒绝覆盖已有记录。密钥记录必须由管理员单独保管，不能加入 APK、安装包或公共发布目录。

使用自行管理的签名证书构建提供器（密码通过环境变量传递）：

```sh
export ANDROID_HOME=/你的/Android/SDK
export SHELLSMITH_PROVIDER_KS_PASSWORD=你的证书密码
python3 scripts/offline-key-provider.py build \
  --keystore /安全目录/provider.jks --alias provider \
  --output /安全目录/offline-key-provider.apk
python3 scripts/offline-key-provider.py provision \
  --serial 目标设备序列号 --record /安全目录/device-key.private.json \
  --provider-apk /安全目录/offline-key-provider.apk
```

提供器安装成功并由管理员启动后才交付密钥，安装签名冲突或 authority 被占用会停止。测试使用的 Android Debug 证书和测试提供器不用于生产分发。被保护 APK 的实际签名必须与密钥记录相同；预置不会绕过原应用自己的账号、签名或业务授权检查。

## 更新、回退与撤销

每个构建使用独立令牌。更新前先预置新构建，回退窗口内保留旧记录和旧令牌；同包同证书的多个构建可以并存取钥。预置新令牌不会覆盖其他构建的记录。同签名覆盖安装提供器保留已有存储；卸载或清除提供器数据会丢失记录，需要管理员重新预置，不能从 APK 自动恢复。

```sh
python3 scripts/offline-key-provider.py --sdk "$ANDROID_HOME" status \
  --serial 目标设备 --record /安全目录/device-key.private.json
python3 scripts/offline-key-provider.py --sdk "$ANDROID_HOME" revoke \
  --serial 目标设备 --record /安全目录/旧构建.private.json
```

`status` 只确认记录存在，不替代实际 APK 的签名授权和解密检查；非管理员不能查询。`revoke` 仅移除该构建记录，阻断其后续启动，不承诺停止已加载进程或擦除已经恢复的代码。管理员记录和提供器签名证书需要独立备份，不能随 APK 分发。

### 已有测试提供器迁移到正式签名

Android 13/API 33 以上、且管理员仍持有旧签名私钥时，可以使用平台的 [v3.1 签名轮换](https://source.android.com/docs/security/features/apksigning/v3-1)原位迁移。先核对已安装提供器的旧证书，使用同一包名、authority 和存储格式构建迁移 APK；密码通过环境变量传递：

```sh
apksigner rotate --out /安全目录/provider.lineage \
  --old-signer --ks /安全目录/旧证书.jks --ks-key-alias old \
  --ks-pass env:PROVIDER_OLD_STORE --key-pass env:PROVIDER_OLD_KEY \
  --new-signer --ks /安全目录/正式证书.jks --ks-key-alias release \
  --ks-pass env:PROVIDER_NEW_STORE --key-pass env:PROVIDER_NEW_KEY
apksigner sign --ks /安全目录/旧证书.jks --ks-key-alias old \
  --ks-pass env:PROVIDER_OLD_STORE --key-pass env:PROVIDER_OLD_KEY \
  --next-signer --ks /安全目录/正式证书.jks --ks-key-alias release \
  --ks-pass env:PROVIDER_NEW_STORE --key-pass env:PROVIDER_NEW_KEY \
  --lineage /安全目录/provider.lineage --rotation-min-sdk-version 33 \
  --out /安全目录/provider-migration-api33.apk /安全目录/provider-unsigned.apk
adb -s 目标设备 install -r /安全目录/provider-migration-api33.apk
```

隔离检查应先验证迁移前后 UID 不变、已有多个构建仍可实际取钥、新证书覆盖保留记录、旧证书回装被拒绝。迁移成功后，可以再覆盖仅用正式证书签名的提供器，复核实际取钥。此流程不卸载、不清除提供器数据，也不增加旧签名回退能力。

上述迁移 APK 仅用于 Android 13 以上的既有测试安装；v3.1 在较低系统继续使用旧签名。新设备和旧系统的新安装使用仅由正式证书签名的常规提供器。当前回归已覆盖 API 28 的正式签名新安装、API 37 的隔离轮换，以及 API 35 真机原位迁移；不据此承诺低于 API 33 的旧测试签名迁移。

## API 31 以上无自管明文缓存候选

复用现有必须内存 DEX 与 SO memfd 加载器，可显式生成 USB 取钥候选：

```sh
python3 scripts/prepare-native-memory-resources.py \
  shield-stub/build/outputs/resources/resources-memory-required.zip \
  /安全目录/resources-offline-native-memory-required.zip \
  --sdk "$ANDROID_HOME" --ndk "$ANDROID_HOME/ndk/29.0.14206865"
```

加固时同时指定该资源、`--profile strict` 和 `--offline-key-output`。输入 APK 最低 API 必须已达到 31；工具不会自动提升最低版本。该候选清理旧自管 DEX/SO 缓存，失败不回退到文件加载。未选择保护的库、公开 Native 桥和应用自己的其他缓存不属于此承诺。它仍是显式内部候选，需要针对目标厂商、插件和业务路径验证，不作为 AAB 或旧系统的兼容承诺。

## 设备端边界

- 预置和撤销只允许 shell/root UID，属于已授权 USB 管理员操作。
- 取钥按 Binder 调用 UID、调用包名和实际签名证书匹配，其他应用和错误证书被拒绝。
- IKM 由提供器中的 Android Keystore AES-GCM 密钥包裹后保存，令牌、包名和证书作为附加认证数据。
- 首启和 DEX 缓存命中都重新取钥。未预置、提供器不可用、记录撤销或认证失败时停止加载，不回退到包内公开密钥。
- 提供器不可卸载、清数据或任意换签；否则已预置应用需要重新配置。更新应用构建后也需要预置该构建的新令牌。
- APK 和提供器 APK 都不包含 IKM，但管理员记录、已授权设备和运行中进程仍是信任边界。文件加载模式仍在应用私有目录保存明文 DEX/SO 缓存；撤销阻断后续正常启动，不等于擦除已恢复代码。该方案不承诺防止控制进程或取得 root 的攻击者获取明文。

## 内存与验证

文件 DEX 加载路径在载荷认证后逐个解压、写入只读临时文件并立即释放。保留原有完整根摘要、`.done` 和目录发布校验；失败不发布部分结果。认证解密复用 JNI 已拥有的缓冲，多层压缩以 Reader 串接。直接缓冲区路径也逐个移交 DEX，不再先保存整批 Native DEX 后复制；成功缓冲的生命周期仍由 ART/Java 管理。当前仍整体读取并认证压缩载荷，峰值不是恒定内存，内存加载仍需保留完整业务代码。

```sh
cargo test -p shield-core -p shield-cli
python3 tests/scripts/check-runtime-access-gate.py
SHELLSMITH_PROVIDER_KS_PASSWORD=你的测试证书密码 \
  python3 tests/scripts/check-offline-key-provider.py \
  --serial 测试设备 --keystore /测试证书 --alias 测试别名
```

JNI 检查包含 32 MiB Java 堆下恢复三个各 20 MiB 的 DEX、整批数组对照 OOM、载荷认证失败不交付文件和运行时阻断。设备检查覆盖未预置、错误证书、合法调用、非管理员预置拒绝和撤销。真实录音、账号登录、能耗及业务数据保留需另外执行，隔离测试应用不能替代这些验收。

提供器卸载恢复检查使用独立包，仅允许模拟器，不操作正式提供器或真机：

```sh
SHELLSMITH_PROVIDER_KS_PASSWORD=测试证书密码 \
  python3 tests/scripts/check-offline-key-lifecycle.py --serial 模拟器序列号 \
  --sdk "$ANDROID_HOME" --keystore /测试证书 --alias 测试别名
```
