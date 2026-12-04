# Shellsmith 文档

从[官网](https://android-xiao-jun.github.io/Shellsmith/)、[在线文档](https://android-xiao-jun.github.io/Shellsmith/docs/)、[README](../README.md)或[使用指南](usage.md)开始。在线文档由本目录自动生成，不另存正文。历史版本交给[发布记录](../.github/release-notes/versions/)与 Git；不维护路线图、逐轮日记或重复设计说明。

| 需要了解 | 文档 |
|---|---|
| GUI、证书、CLI、资源与界面选项 | [使用指南](usage.md) |
| Android SO 加固、PSO4、强制纳入与逐库报告 | [SO 加固指南](native-so.md) |
| MCP 工具及 Agent 接入 | [MCP](mcp.md) |
| 开发环境、编译与 API 19 工具链 | [编译指南](ops/build.md) |
| 安装、签名、崩溃及问题反馈 | [排障](ops/troubleshooting.md) |
| 模块接线、包格式、密钥与 Native 打包 | [技术内参](design/internals.md) |
| 多渠道打包、Walle 渠道号写入与 Android 端接入 | [多渠道打包设计](design/channel-packaging.md) |
| 缓存认证、环境策略和原生归档 | [运行时安全](design/runtime-security.md) |
| iOS 工程接入、签名与限制 | [iOS](design/ios-hardening.md) |
| BYOS 取钥服务接口 | [HTTPS 协议](design/byos-key-server.md) |
| 风险事件、签名、授权版本与撤销 | [风险协议](design/byos-risk-events-v2.md) |
| USB 离线预置、升级与撤销 | [受控预置](design/offline-key-provisioning.md) |
| 业务授权、登录持钥证明与防重放 | [后端接入](design/business-authorization-integration.md) |
| Android/iOS 显式业务资源授权 | [资源协议](design/protected-resource-protocol.md) |
| 统计、错误报告、应用分享与维护 | [数据说明](ops/telemetry.md) |
| 兼容矩阵、设备回归与发布门禁 | [测试清单](process/test-checklist.md) |
| 版本、打包、签名更新和发布 | [发布流程](process/release.md) |
| 威胁边界、A/B 证据状态与复现 | [安全证据](evidence/README.md) |

当前规则只在对应入口维护；删除或合并时同步修改链接及脚本检查。文档结构齐全不等于已通过设备、渠道或真实服务验收。
