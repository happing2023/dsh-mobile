import UserNotifications

final class NotificationService: UNNotificationServiceExtension {
    // Synchronous local operation. The original APNs alert is safe if iOS skips or expires the extension.
    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler handler: @escaping (UNNotificationContent) -> Void) {
        guard let message = PushPreview.open(request.content.userInfo), let status = message.status,
              let content = request.content.mutableCopy() as? UNMutableNotificationContent else {
            handler(request.content)
            return
        }
        content.title = message.name + " · " + status
        content.body = message.body
        if let chat = message.chatId, !chat.isEmpty {
            content.userInfo["isBot"] = true
            content.userInfo["sessionID"] = chat
            if message.event == "completed", let reply = message.detail, !reply.isEmpty {
                handler(BotNotificationAvatar.decorate(content, sender: message.name, status: status))
                return
            }
        }
        handler(content)
    }
}
