# iOS APNs 与 Cloudflare Workers 部署及联调

同一台受信任的 Gateway 可同时向多台已配对设备发送沙盒推送。允许通知、关闭本地通知并连接支持推送的网关后，App 根据签名自动登记。默认开源构建仅使用本地通知和本地实时活动。官方维护者通过 [本机签名配置](../config/README.md) 启用推送后，Release 才使用 `PushProduction`。在「设置 → 通知」管理授权、本地提醒和推送测试，沿用已有通知点击路由。旧网关需更新后才能使用远程推送。Android 的本地提醒保持不变。此前的 [FC 和 EMAS 设计](ios-stateless-push-plan.md) 保留作备选。

「设置 → 通知 → 本地通知」是本设备所有主机共用的持久选择。支持 APNs 的 iOS 版本默认关闭本地通知，已有明确偏好优先。开启后仅使用本地通知，停用 APNs 测试、普通推送和实时活动的远程更新。退出 App 或后台连接中断后，本地提醒可能无法送达。关闭本地通知后，若通知总开关和系统权限允许，App 会重新登记，保留原订阅范围。切换主机、网关重连、重启 App 和重新开启通知总开关均不改变此选择。

切到本地或关闭总开关时，App 取消系统远程登记并通过在线网关撤销订阅。移除主机、主动断开或切换到单会话时，App 也会记录需要撤销的旧授权。离线待办只保存账户摘要和操作编号，恢复后用当前签名环境的钥匙串凭据直接向 Worker 请求撤销。被限流时按服务端提示错峰重试，其他失败在运行期间每 5 分钟重试，启动或重连时复查。成功更新订阅可以替换旧授权，迟到的响应无法清除较新的待办。完全离线时服务端需等到请求送达才能停止投递，已提交给 Apple 的消息可能仍在途中。

## V2 双环境与 TestFlight 发布

| 项目 | 日常开发 | TestFlight 和 App Store |
| --- | --- | --- |
| aps-environment | development | production |
| 主应用 Bundle ID | 目前为 com.example.dshmobile | com.lichaofan.dshmobile |
| Worker | whaleness-push-dev | whaleness-push-production |
| HTTPS 域名 | push-dev.whaleness.cc | push.whaleness.cc |
| APNs | api.sandbox.push.apple.com | api.push.apple.com |
| App Attest | development | production |
| 边缘限流命名空间 | 2103、2104 | 2203、2204 |

正式和沙盒 Worker 均已部署。默认 deploy 和开发版继续使用 Sandbox。即使 Vite 传入普通的 production 模式也只生成 Sandbox 配置。仅 `--mode apns-production` 选择正式 Worker。两个 Worker 各自导出 SQLite Durable Object，数据库、挑战、授权凭证、令牌密文、nonce、去重记录和应用内配额分开。生产环境不接受模拟器凭证。Apple 说明见 [aps-environment](https://developer.apple.com/documentation/bundleresources/entitlements/aps-environment) 和 [基于令牌的 APNs 连接](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns)。

iOS 真机从主程序的代码签名读取权限。当前解析器支持薄 64 位 Mach-O 的 XML entitlement 槽位，未识别格式或环境不匹配时关闭远程推送。仅启用推送的 Debug 模拟器使用 Sandbox。两套环境使用不同的 Keychain 账户，沙盒保留旧账户。首次换环境必须重新获取设备和实时活动令牌并登记，禁止复制旧订阅。正式包只允许已固定网关指纹、支持 `apns-environments-v2` 的 V2 连接。

### 正式环境运维

两个域名共用一条 WAF 规则，按边缘节点与 IP 合并计数，每 10 秒 60 次，超限阻断 10 秒。仅匹配上表中的两个完整域名。Worker 内部另按接口、网关和设备限流，详见下文。两个服务均关闭 workers.dev 和预览入口。

在 `push-worker` 运行 `npm run check`、`npm test` 和 `npm run preview:production`。确认预演为 production 且 SIMULATOR 为 disabled 后，用 `npx cf deploy --mode apns-production` 更新正式 Worker，保留现有密钥。仅首次部署或有计划地轮换时才提供 `--secrets-file`，临时文件必须位于仓库外，权限为 0600，用后删除。生产环境有独立的 APNS_TEAM_ID、APNS_BUNDLE_ID、APNS_KEY_ID、APNS_PRIVATE_KEY、MAC_KEY 和 VAULT_KEY。直接替换后两项会影响已有设备与密文。

部署后检查每个域名的 `POST /v2/challenge` 对本环境返回 200，对另一环境返回 400。未签名的 `POST /v2/push` 应返回 401。入口检查不能证明 Apple 已接受正式密钥或真机已收件。

### 首次 TestFlight 前的操作

1. 在 Apple 开发者后台确认正式 App ID 已启用 Push Notifications 和 App Attest，并核对正式密钥的授权范围。
2. 发布支持双环境的同一版 V2 网关。确认本机配置已引入 `Push.xcconfig`，主应用 Release 的 Code Signing Entitlements 指向 `PushProduction.entitlements`，完成签名并导出。用 `python3 scripts/verify-push-signing.py production /path/to/Payload/DshMobile.app` 检查最终签名。调试包使用参数 `sandbox`。不要根据 Debug/Release 名称或商店收据选择推送环境。
3. TestFlight 内测真机确认能读到正式权限，校验 App Attest、重新登记、测试提醒、断线全会话与实时活动。与 Sandbox 并行验证一边注销、ACK 和限流不会影响另一边，然后再开放外部测试。禁止用换域重试的方法处理无效令牌。

## 配对和推送

1. 在 DSH 加载更新后的 Mobile Gateway 插件。无需配置中转 URL 或共享密钥。首次启用或更换网关签名密钥后，在可信环境重新扫码，二维码携带网关公钥指纹。缺少指纹时不发送推送凭证。
2. KMP 检查控制连接的认证结果和设备摘要，iOS 验证 Ed25519 签名与指纹。登记、测试、ACK 和退订使用带连接随机数和递增序号的 JWE。网关首次开启局域网监听器时，在设备文件旁创建独立的 TLS 证书和私钥，文件后缀为 `.lan-tls.json`。扫码时 `lanTls` 绑定端口和证书指纹，App 在传输配对码和凭据前验证 WSS。公网 WSS 沿用系统信任链。仅本机回环和内嵌 Tailscale 隧道可保留旧 WS。请从可信管理端扫码。证书有效期 5 年，到期后由管理员移出旧文件并重启插件生成新证书，所有局域网设备重新扫码。
3. App 直接通过 HTTPS 向对应 Worker 申请 120 秒挑战并登记 Apple 令牌。首次使用 App Attest，续期校验断言和计数器。原始令牌仅在 App、Worker 和 Apple 间传递。网关只收到受设备、环境与网关签名约束的订阅凭证。每次成功登记换发凭证，旧投递凭证立即失效。首次请求发出前，App 在本机钥匙串中保存随机恢复凭据，Worker 只存摘要。首次回包丢失或 App Attest 密钥失效时，必须重新通过 Apple 证明并匹配恢复凭据才能替换仍生效的登记。普通续期丢包可继续用原密钥签署新挑战。升级前未生成恢复凭据且旧密钥已失效的设备，需要在网关移除旧设备并重新配对。
4. 普通订阅有效 30 天。App 重连时重新登记，持续在线时每 7 天续期。实时活动令牌最多使用 8 小时。断开连接或退出 App 后，仍可由在线网关发送提醒。全会话包括 Web 新建会话。关停期间网关未收到的事件不补发。
5. 网关重启时从设备注册表旁的 `.push-v2.enc` 恢复授权设备和原到期时间。AES-GCM 密钥保存在 `.push-v2.enc.key`，签名私钥保存在 `.push-v2.pem`。三者权限均为 0600。备份时妥善保护密钥，拥有同一系统账号读权限的程序仍能读取。关闭通知、移除设备或关闭网关会触发撤销。离线撤销保留待办并重试，已交给 Apple 的提醒无法撤回。

### 普通通知的端到端加密预览

新版本首次连接时，iOS 验证扫码固定的网关签名公钥。主应用为每个网关、设备和环境创建独立的 RSA 3072 位密钥，私钥只存放在本机主应用和 NotificationService 共享的钥匙串中，首次解锁后可用。KMP 只在加密的 `push-register` 中向网关提供可选的 `previewKey`。更新后须打开一次 App 并连上网关，已有可信配对无需重新扫码。

网关按设备加密会话名或 Bot 名、问题摘要、事件状态和对应的回复、审批理由、提问或一行异常。正文最多保留 80 个问题字符和 180 个回复字符。预览不主动提取思考块、附件或工具参数。用 RSA-OAEP-256 和 A256GCM 封装 JWE，网关用 Ed25519 签名绑定跳转信息与密文。Worker 和 APNs 仍能处理投递标识、事件类型、时间和密文长度。保护范围限于网关到设备的通知预览，普通聊天连接、模型请求和实时活动各有独立的数据路径。

通知扩展离线验签、校验时间并解密，成功后替换通用提醒。未登记公钥、内容过大、重启后尚未首次解锁、扩展未运行、签名无效或预览已超过 6 分钟时，仅显示通用提醒。锁屏显示受 iOS 的「显示预览」设置控制。发送测试通知只验证推送通道，需用实际会话验证预览。正式部署时先更新对应 Worker，再让新版网关和 App 启用预览。导出后用签名检查脚本核对主程序、通知扩展和共享钥匙串。

### Bot 消息头像

「设置 → 通知 → 显示 Bot 头像」默认开启，独立于本地通知开关。主机和 App 发起的 Bot 对话共用同一聊天标识。主应用通过已配对的网关读取头像，按主机和聊天标识分开保存缩略图。通知扩展只对验签解密后含 Bot 聊天标识和回复的完成事件使用缩略图，头像不进入推送载荷。无图、关闭头像、普通会话、审批、提问、异常与测试通知沿用常规图标。系统的通信通知样式会使用发送者名称作为标题，因此执行状态保留在正文。

主应用签名需包含 Communication Notifications，主应用和 NotificationService 需使用相同的 App Group。测试请使用有头像的 Bot，先打开 App 连接一次该主机，再从主机或 App 发起对话并让 App 进入后台。Android 仅在本地 Bot 消息通知中设置大图标，状态栏小图标仍为应用图标。

### 排查退出 App 后没有提醒

先区分 Apple 签发设备令牌与日常网关订阅。日志中的 `APNs device token received` 只说明前者已完成。独立沙盒联调会撤销自己的临时订阅，不能代替日常配对。

如果日志提示旧配对缺少推送公钥指纹，在可信环境从同一台主机的 Mobile Gateway 生成新配对码，用 App 重新扫码。保留原主机，避免删除会话配置。不要自动采信 WebSocket 握手中声明的指纹。连接成功后，在「设置 → 通知」发送测试通知，确认手机收到。再选择全会话订阅，划掉 App，从这台主机的 Web 端发起任务，检查任务完成提醒。Web 新会话不会新建灵动岛活动。

## 实时活动的范围

普通提醒可以订阅全会话。灵动岛和锁屏实时活动只跟踪本机发送并收到匹配 `requestId` 回执的会话，同时只显示一个。单纯查看会话、收到 Web 端的提问、审批或执行进度，都不会创建或切换实时活动。任务结束后停止跟踪，新的本机发送可重新开启。进程重建时只恢复有本机发起标记的有效活动。Worker 按会话匹配现有活动令牌，仅发送 update 和 end。

### 断线进度

App 已登记活动令牌后，KMP 只把对应的 `activitySessionId` 和普通订阅信息交给网关。设备正在跟踪该会话时沿用 WebSocket 更新。会话连接断开或切走后，网关从 DSH 获取该活动的流式快照和增量，首次约 1 秒后发送进度，后续有变化时每 20 秒最多发送一次。重连后停止接管。提问、审批会暂停进度，完成或失败会停止跟踪。上述关键事件沿用原有提醒流程，不等待 20 秒。

进度内容仅含固定阶段或工具类别、步骤编号、当前思考或回复阶段的累计字数。网关不上传原文、推理、工具名、命令、路径和参数。Worker 校验字段和范围，用固定文案构造 `liveactivity` 更新，不生成普通通知。进度采用 APNs 优先级 5，20 秒过期，同一会话的旧进度可被合并。系统可能延迟投递。没有新事件时不制造进度。此限制只针对远程更新，在线时仍沿用原有本地展示。

进度与普通提醒分别限流。Worker 每设备最短间隔 15 秒，每网关滚动 24 小时最多 2,000 条进度。进度只保留去重和计数记录，不保存内容、不重试。活动过期或失效后只清除活动绑定，保留普通提醒。旧版 App 未携带活动会话标识时不会启动断线进度。

## 沙盒运维

[Worker](../push-worker) 只通过自定义域名提供服务。关闭 workers.dev、预览 URL、自动请求日志和追踪，避免 APNs URL 中的令牌进入日志。在 `push-worker` 执行 `npm ci`、`npm run check`、`npm test` 和 `npm run smoke`，最后一项需要相邻的网关仓库。用 `npm run deploy -- --dry-run` 预演，`npm run deploy` 只部署沙盒。保留现有 MAC_KEY 和 VAULT_KEY，直接更换会影响已有订阅。模拟器仅允许预先指定的短期公钥与网关，完成后立即将 SIMULATOR 设回 disabled。

Worker 在进入数据库前校验网关签名和凭证。每个网关使用独立 SQLite Durable Object，最多 64 台有效设备。Apple 令牌以 AES-256-GCM 加密，撤销、过期或 APNs 返回 410 后清除令牌密文。nonce 保留 5 分钟，按设备身份、会话和事件去重 24 小时。普通提醒每设备每分钟最多 10 条、滚动 24 小时最多 300 条，审批和提问可以使用预留余量，总计最多 15 条和 360 条。网关每日总量按有效设备数放大，上限 10 倍。每 10 秒最多一次测试，测试不重试。网关遇到限流或临时错误时最多延迟重试两次，收到 ACK 或撤销后取消。Worker 对 Apple 的临时失败也最多重试两次。

边缘按接口和来源 IP 设置每分钟 600 次上限，挑战和注册分别按网关与设备组合限每分钟 20 次。验签后的请求另按网关区分普通提醒、审批提问、进度和撤销。每个边缘位置每个接口设每分钟 3,000 次保护上限。这些局部限流无法保证免费额度不耗尽。外层 WAF 还会限制共用出口的短时突发流量。保留第三方额度告警。

升级时先更新 Worker，再更新网关和 App。首次运行会补齐数据库列，不需要替换现有密钥。网关启用新监听器后，旧的局域网明文客户端会断连，需要更新 App 并重新扫码。

### V2 真机投递回归

使用已信任并解锁的 iPhone，允许本地网络、通知和实时活动。Mac 与手机应在同一可信局域网。App ID 和开发描述文件需包含 APNs 和 App Attest。测试时手机使用 Apple 开发环境，测试插件生成临时配对及签名密钥，无需启用模拟器签名。

```sh
UDID="已连接 iPhone 的 UDID"
xcodebuild -project DeepSeekHarnessMobile.xcodeproj -scheme DeepSeekHarnessMobile \
  -configuration Debug -destination "platform=iOS,id=$UDID" \
  IPHONEOS_DEPLOYMENT_TARGET=17.0 -disableAutomaticPackageResolution \
  -only-testing:DeepSeekHarnessMobileTests/GatewayProtocolTests/testLiveAPNsSandbox build-for-testing
cd push-worker
DSH_TEST_PHYSICAL=1 DSH_TEST_LAN_INTERFACE=en0 npm run live -- "$UDID"
```

如需同时验证注册恢复和离线退订，在最后一条命令前加 `DSH_TEST_RECOVERY=1`。测试只移除临时沙盒账户的首次授权回包，保留钥匙串中的恢复凭据。手机重新完成 App Attest 并验证通知后，断开网关的手机直接向 Worker 退订。网关用旧授权再次撤销应返回 HTTP 410。此处手机仍能访问互联网。

真机测试会安装 Debug 包并检查首次登记、活动令牌更新、远程测试提醒以及断开连接后的独立进度（第 3 步 · 已生成 5 字）、提问、Web 新会话完成提醒和本机活动结束。脚本直接传入临时配对凭据和独立的网关指纹，不覆盖扫码 UI。真机用前台回调判断送达。后台通知中心验证使用单独授权的模拟器。单会话模式下先选择有效会话再测试。测试结束后撤销临时订阅。
