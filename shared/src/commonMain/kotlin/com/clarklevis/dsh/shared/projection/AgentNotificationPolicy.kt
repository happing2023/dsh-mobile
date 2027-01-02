package com.clarklevis.dsh.shared.projection

enum class LocalAlertAction { SKIP, MARK_READ, NOTIFY }

object AgentNotificationPolicy {
    const val masterKey = "agentUserNotification.enabled"
    const val preferenceKey = "agentUserNotification.localEnabled"
    const val botAvatarKey = "agentUserNotification.botAvatars"
    const val defaultBotAvatars = true

    // 只给聊天消息展示发送者，完成状态、审批、异常和普通会话不使用头像。
    fun isBotMessage(kind: String, text: String): Boolean =
        (kind == "message" || kind == "group") && text.isNotBlank()

    const val defaultEnabled = true
    // 只在没有保存过选择时采用平台默认值。网络和网关的临时状态不改变用户选择。
    fun defaultLocalEnabled(remoteSupported: Boolean): Boolean = !remoteSupported
    fun remoteEnabled(master: Boolean, local: Boolean): Boolean = master && !local

    const val allSessionsKey = "agentUserNotification.allSessions"
    const val defaultAllSessions = true

    fun includesSession(allSessions: Boolean, selected: String?, eventSession: String): Boolean =
        eventSession.isNotBlank() && (allSessions || selected == eventSession)


    // 前台已展示的结果无需补发。仍需回答的请求在切到后台时重新判断。
    fun localAction(enabled: Boolean, inBackground: Boolean, requiresResponse: Boolean): LocalAlertAction =
        when {
            !inBackground && !requiresResponse -> LocalAlertAction.MARK_READ
            !enabled || !inBackground -> LocalAlertAction.SKIP
            else -> LocalAlertAction.NOTIFY
        }
}
