## 功能更新

- **在设置首页管理通知**。在支持 Apple 推送的 iOS 版本中，可订阅当前主机的全部会话（包括 Web 新建的会话），也可只订阅当前会话。发送测试通知只走 APNs，遇到问题可在同一页查看权限和注册状态。
- **直接查看任务结果**。iOS 远程通知可显示会话名、问题摘要、执行状态、助手回复、审批请求和异常信息。预览内容由网关端到端加密，在设备上解密。解密失败时只显示通用提醒。锁屏上显示多少内容取决于系统通知预览设置。
- **识别 Bot 消息**。从主机或手机发起的 Bot 对话都可在通知中显示 Bot 头像。此选项默认开启，仅用于 Bot 对话，可单独关闭。点按通知可回到对应会话。加载头像和会话信息不会把消息标为已读。
- **断线后继续跟踪进度**。在支持实时活动的 iPhone 上，从 App 发起并跟踪的会话可在连接断开后通过推送更新锁屏和灵动岛。远程进度仅包含阶段、步骤、工具类别和已生成字数。订阅全部会话不会为每个 Web 任务创建实时活动。
- **随时切回本地通知**。iOS 开启本地通知后会停用远程提醒和实时活动推送，关闭本地通知后才恢复远程注册。Android 继续使用本地通知。使用本地模式时，App 需要保持与网关连接。没有 Apple 推送权限的侧载包仅支持本地提醒。
- **加密局域网连接**。两端通过扫码核对网关证书，使用 WSS 保护配对、控制和视频连接。升级后若旧配对缺少证书信息，请从可信主机重新扫码配对。
- **可靠性和兼容性**。两端共享订阅和通知筛选规则。改进设备注册重试、离线取消订阅及重复消息处理，按设备限制推送频率并为审批提醒预留额度。开发与正式推送环境分离。修正 Android 弹出菜单位置，更新双语提示、隐私与网关文档，补充签名、加密通知、Bot 头像和证书校验测试。

## 必需插件

请先安装或升级 [dsh-plugin-mobile-gateway](https://github.com/Clarklevis1995/dsh-plugin-mobile-gateway) 至 **0.14.0 或更高版本**，然后完整退出并重新启动 `dsh web`。

```bash
dsh plugin --profile web add dsh-plugin-mobile-gateway@0.14.0
```

---

## What's New

- **Manage notifications at the top of Settings.** On iOS builds with Apple push support, subscribe to all sessions on the current host, including new web sessions, or just the current session. Test notifications use APNs only. Check permissions and registration status on the same page.
- **Read task results in notifications.** iOS push notifications can show the session name, a summary of your question, task status, assistant replies, approval requests and errors. The gateway encrypts previews end to end. Your device decrypts them or shows a generic alert if decryption fails. System preview settings control what appears on the Lock Screen.
- **Recognize Bot messages.** Notifications for Bot conversations started on the host or phone can show the Bot’s avatar. This option is on by default, applies only to Bot chats and can be turned off separately. Tap a notification to reopen the conversation. Loading avatars and session details leaves unread messages intact.
- **Follow progress after a disconnect.** On iPhones with Live Activities, sessions started and tracked in the app can keep updating the Lock Screen and Dynamic Island via push. Remote progress is limited to phase, step, tool category and generated character count. Subscribing to all sessions does not start a Live Activity for every web task.
- **Switch to local notifications.** Enabling local notifications on iOS stops remote alerts and Live Activity pushes until you turn local mode off and registration resumes. Android continues to use local notifications. Local alerts require a gateway connection. Sideloaded builds without Apple push entitlements only support local alerts.
- **Connect securely over LAN.** Both platforms verify gateway certificates during QR pairing and use WSS for pairing, control and video connections. If a previous pairing lacks certificate details, scan a fresh code from your trusted host.
- **Reliability and compatibility.** Both platforms share subscription and notification filtering rules. Improved registration retries, offline unsubscription and duplicate handling. Per-device rate limits reserve capacity for approval alerts. Development and production push environments are separate. Fixed Android pop-up placement, updated translations, privacy and gateway documentation, and added tests for signing, encrypted notifications, Bot avatars and certificate checks.

## Required Plugin

Install or upgrade [dsh-plugin-mobile-gateway](https://github.com/Clarklevis1995/dsh-plugin-mobile-gateway) to **0.14.0 or later**, then fully quit and restart `dsh web`.

```bash
dsh plugin --profile web add dsh-plugin-mobile-gateway@0.14.0
```
