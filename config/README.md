# iOS 本地构建与签名

## 开源构建

所有 iOS target 的 Debug 和 Release 都读取 [Signing.xcconfig](Signing.xcconfig)。模拟器直接使用示例包名 `com.example.dshmobile.community`，无需个人配置、推送密钥或 Cloudflare 账号。首次构建前按 [iOS 运行说明](../README.zh-CN.md#运行-ios) 准备工具链。

在自己的真机上运行时，先在 Xcode 登录 Apple 账号，然后在仓库根目录执行以下命令。已有配置时直接编辑原文件。

```bash
cp -n config/Local.xcconfig.example config/Local.xcconfig
```

填写自己可注册的 `LOCAL_BUNDLE_IDENTIFIER` 和 `LOCAL_DEVELOPMENT_TEAM`。主应用和扩展自动使用同一团队，扩展标识以主应用包名为前缀。可用 `LOCAL_EXTENSION_SUFFIX` 为分享、操作和实时活动扩展追加后缀，或仅用 `LOCAL_SHARE_SUFFIX` 调整分享和操作扩展。通知服务扩展固定追加 `.NotificationService`。

开源构建默认使用本地通知和本地实时活动，需要与网关保持连接。默认不请求 APNs、App Attest、通信通知、共享钥匙串、App Groups 或 HealthKit 权限。跨应用分享收件箱、共享头像和健康数据读取依赖相应授权。普通开发无需填写任何官方标识。

## 官方维护者

`Local.xcconfig` 已被 Git 忽略。请通过此文件配置本机签名，避免在 Xcode 中给单个 target 写入固定值。需要官方推送时，在该文件中加入 `#include "Push.xcconfig"`，填写 `LOCAL_APP_GROUP`，并为正式真机分别设置下列覆盖值。

- `LOCAL_BUNDLE_IDENTIFIER[config=Release][sdk=iphoneos*]`
- `LOCAL_APP_GROUP[config=Release][sdk=iphoneos*]`
- `LOCAL_SHARE_SUFFIX[config=Release][sdk=iphoneos*]`（已有扩展标识带后缀时）
- `LOCAL_DEVELOPMENT_TEAM[config=Release][sdk=iphoneos*]`（团队不同时）

[Push.xcconfig](Push.xcconfig) 为 Debug 选择 PushDebug，为 Release 选择 PushProduction。请沿用 Apple 已注册的 App ID、扩展 ID、团队和共享容器。真机还会检查实际签名，服务端验证 App Attest。构建选项本身不能授权使用推送服务。私钥和 Worker 凭据始终留在服务端，禁止写入工程和本机签名配置。

正式导出后按 [推送验证说明](../Docs/ios-cloudflare-push.md) 核对最终签名。提交工程变更时一并提交 `config/Signing.xcconfig`、`config/Push.xcconfig` 和 `NotificationService/`。发布前用无本机配置的干净副本验证默认配置。
