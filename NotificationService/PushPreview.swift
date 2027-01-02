import CryptoKit
import Foundation
import Security

/// Shared by the app and its notification service only. The relay never receives a private key.
enum PushPreview {
    private struct Recipient: Codable {
        let signer: Data
        let privateKey: Data
    }

    private struct Header: Decodable {
        let alg: String
        let enc: String
        let kid: String
        let iat: Int
    }

    struct Message: Decodable {
        let name: String
        let chatId: String?
        let prompt: String?
        let detail: String?
        let event: String

        var status: String? {
            switch event {
            case "completed": return "执行完成"
            case "failed": return "执行失败"
            case "question": return "需要回答"
            case "approval": return "需要审批"
            default: return nil
            }
        }

        var body: String {
            let parts = [prompt.map { "问：" + $0 }, detail.map {
                switch event {
                case "completed": return "答：" + $0
                case "failed": return "异常：" + $0
                case "approval": return "待审批：" + $0
                default: return "待回答：" + $0
                }
            }].compactMap { $0 }
            return parts.isEmpty ? "打开 App 查看详情" : parts.joined(separator: "\n")
        }
    }

    private static func query(_ kid: String) -> [String: Any]? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "PushPreviewAccessGroup") as? String,
              !group.isEmpty else { return nil }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccessGroup as String: group,
                kSecAttrService as String: "cc.whaleness.notification.jwe.v1",
                kSecAttrAccount as String: kid]
    }

    private static func load(_ kid: String) -> Recipient? {
        guard var request = query(kid) else { return nil }
        request[kSecReturnData as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &result) == errSecSuccess,
              let bytes = result as? Data else { return nil }
        return try? JSONDecoder().decode(Recipient.self, from: bytes)
    }

    private static func key(_ bytes: Data) -> SecKey? {
        SecKeyCreateWithData(bytes as CFData, [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate
        ] as CFDictionary, nil)
    }

    /// Called off the main thread after checking the gateway's QR pin and signature.
    static func prepare(signer: Data, device: String, environment: String) -> String? {
        let pin = SHA256.hash(data: signer).map { String(format: "%02x", $0) }.joined()
        let kid = SHA256.hash(data: Data("\(pin).\(device).\(environment)".utf8))
            .map { String(format: "%02x", $0) }.joined()
        if load(kid) == nil {
            guard var request = query(kid),
                  let generated = SecKeyCreateRandomKey([
                    kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 3072
                  ] as CFDictionary, nil),
                  let bytes = SecKeyCopyExternalRepresentation(generated, nil) as Data?,
                  let value = try? JSONEncoder().encode(Recipient(signer: signer, privateKey: bytes)) else { return nil }
            request[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            request[kSecValueData as String] = value
            let result = SecItemAdd(request as CFDictionary, nil)
            guard result == errSecSuccess || result == errSecDuplicateItem else { return nil }
        }
        guard let saved = load(kid), saved.signer == signer, let secret = key(saved.privateKey),
              let pub = SecKeyCopyPublicKey(secret),
              let bytes = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { return nil }
        return encode(bytes)
    }

    private static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func decode(_ text: String) -> Data? {
        let base = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let bytes = Data(base64Encoded: base + String(repeating: "=", count: (4 - base.count % 4) % 4)),
              encode(bytes) == text else { return nil }
        return bytes
    }

    static func open(_ info: [AnyHashable: Any], now: Date = Date()) -> Message? {
        guard let compact = info["preview"] as? String, compact.utf8.count <= 3200,
              let profile = info["gatewayID"] as? String, let session = info["sessionID"] as? String,
              let event = info["eventID"] as? String else { return nil }
        let parts = compact.components(separatedBy: ".")
        guard parts.count == 6, let header = decode(parts[0]),
              let h = try? JSONDecoder().decode(Header.self, from: header),
              h.alg == "RSA-OAEP-256", h.enc == "A256GCM", h.kid.utf8.count == 64,
              (-60...360).contains(Int(now.timeIntervalSince1970) - max(0, h.iat)),
              let saved = load(h.kid), let signer = try? Curve25519.Signing.PublicKey(rawRepresentation: saved.signer),
              let signature = decode(parts[5]) else { return nil }
        let route = [profile, session, event].map { encode(Data($0.utf8)) }.joined(separator: ".")
        let signed = "whaleness-preview-v1." + route + "." + parts.prefix(5).joined(separator: ".")
        guard signer.isValidSignature(signature, for: Data(signed.utf8)),
              let secret = key(saved.privateKey), let wrapped = decode(parts[1]), wrapped.count == 384,
              let raw = SecKeyCreateDecryptedData(secret, .rsaEncryptionOAEPSHA256, wrapped as CFData, nil) as Data?,
              raw.count == 32, let iv = decode(parts[2]), iv.count == 12, let body = decode(parts[3]),
              let tag = decode(parts[4]), tag.count == 16,
              let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: body, tag: tag),
              let clear = try? AES.GCM.open(box, using: SymmetricKey(data: raw), authenticating: Data(parts[0].utf8)),
              let message = try? JSONDecoder().decode(Message.self, from: clear),
              !message.name.isEmpty, message.status != nil else { return nil }
        return message
    }
}
