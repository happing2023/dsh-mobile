import CryptoKit
import Foundation
import Intents
import UserNotifications

/// The extension has no network dependency. Only verified Bot conversations reach this lookup.
enum BotNotificationAvatar {
    private static let group = (Bundle.main.object(forInfoDictionaryKey: "ShareAppGroup") as? String)
        .flatMap { $0.isEmpty ? nil : $0 }
    static let defaults = group.flatMap { UserDefaults(suiteName: $0) }
    static let enabledKey = "agentUserNotification.botAvatars"
    static var enabled: Bool { defaults?.object(forKey: enabledKey) as? Bool ?? true }

    static func digest(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func directory(_ gateway: String) -> URL? {
        guard !gateway.isEmpty, let group else { return nil }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)?
            .appendingPathComponent("Library/Caches/BotNotificationAvatars", isDirectory: true)
            .appendingPathComponent(digest(gateway), isDirectory: true)
    }

    static func decorate(_ content: UNMutableNotificationContent, sender name: String,
                         status: String? = nil) -> UNNotificationContent {
        guard enabled, content.userInfo["isBot"] as? Bool == true,
              let gateway = content.userInfo["gatewayID"] as? String,
              let chat = content.userInfo["sessionID"] as? String, !chat.isEmpty, !name.isEmpty,
              let directory = directory(gateway),
              let image = try? Data(contentsOf: directory.appendingPathComponent(digest(chat))),
              !image.isEmpty, image.count <= 65536 else { return content }

        // Scope the SiriKit handle to one host. No address book identifier or message body is donated.
        let id = directory.lastPathComponent + "." + digest(chat)
        let avatar = INImage(imageData: image)
        let sender = INPerson(personHandle: INPersonHandle(value: id, type: .unknown),
                              nameComponents: nil, displayName: name, image: avatar,
                              contactIdentifier: nil, customIdentifier: id)
        let intent = INSendMessageIntent(recipients: nil, outgoingMessageType: .outgoingMessageText,
                                         content: nil, speakableGroupName: nil,
                                         conversationIdentifier: id, serviceName: nil,
                                         sender: sender, attachments: nil)
        intent.setImage(avatar, forParameterNamed: \.sender)
        let interaction = INInteraction(intent: intent, response: nil)
        interaction.direction = .incoming
        interaction.donate(completion: nil)
        guard let copy = content.mutableCopy() as? UNMutableNotificationContent else { return content }
        // iOS replaces the title and subtitle with the communication sender.
        if let status { copy.body = status + " · " + content.body }
        guard let decorated = try? copy.updating(from: intent) else { return content }
        return decorated
    }
}
