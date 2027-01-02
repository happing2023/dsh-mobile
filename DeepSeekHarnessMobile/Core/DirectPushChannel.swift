import CryptoKit
import DeviceCheck
import Foundation
import Security
import DeepSeekHarnessShared

// 仅保留本次控制连接的公钥和挑战值。Apple 平台负责原生加密，协议字段由 KMP 生成。
final class PushEnvelope {
    let signerBytes: Data
    private let key: SecKey
    private let keyID: String
    private let challenge: String
    private var sequence: Int64 = 0

    init?(pin: String, device: String, capabilities: [String]) {
        func decode(_ text: String) -> Data? {
            let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            return Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4))
        }
        guard let offer = GatewayPush.shared.encryptionOffer(capabilities: capabilities, device: device),
              let raw = decode(offer.publicKey), PushPilot.hex(Data(SHA256.hash(data: raw))) == pin,
              let signer = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              let signature = decode(offer.signature),
              signer.isValidSignature(signature, for: Data(offer.signedText.utf8)),
              let der = decode(offer.encryptionKey),
              let key = SecKeyCreateWithData(der as CFData, [
                kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic
              ] as CFDictionary, nil), SecKeyGetBlockSize(key) == 384,
              SecKeyIsAlgorithmSupported(key, .encrypt, .rsaEncryptionOAEPSHA256) else { return nil }
        signerBytes = raw
        self.key = key
        keyID = PushPilot.hex(Data(SHA256.hash(data: der)))
        challenge = offer.challenge
    }

    // RFC 7516 compact JWE. 加密失败时丢弃，禁止回退到明文。
    func seal(_ payload: String) -> String? {
        func encode(_ data: Data) -> String {
            data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        sequence += 1
        let header = GatewayPush.shared.protectedHeader(keyId: keyID, challenge: challenge, sequence: sequence)
        let aad = encode(Data(header.utf8))
        let cek = SymmetricKey(size: .bits256)
        let raw = cek.withUnsafeBytes { Data($0) }
        guard let wrapped = SecKeyCreateEncryptedData(key, .rsaEncryptionOAEPSHA256, raw as CFData, nil),
              let box = try? AES.GCM.seal(Data(payload.utf8), using: cek, authenticating: Data(aad.utf8)) else { return nil }
        let compact = [aad, encode(wrapped as Data), encode(Data(box.nonce)), encode(box.ciphertext), encode(box.tag)]
            .joined(separator: ".")
        return GatewayPush.shared.encryptedRequest(jwe: compact)
    }
}

/// 每台配对设备独立登记。网关只能拿到绑定其公钥的订阅凭证。
@MainActor
final class DirectPushChannel {
    let environment: String
    private let envelope: PushEnvelope
    private var renewal: Task<Void, Never>?
    private let device: String
    private let registration: PushRegistration
    private var revision = 0
    private var subscription: String?
    private var previewKey: String?
    private(set) var ready = false
    private(set) var failure: String?
    private var pending: Task<Void, Never>?
    #if DEBUG && targetEnvironment(simulator)
    static var testSigner: Curve25519.Signing.PrivateKey?
    #endif

    init?(gateway: String, device: String, environment: String, capabilities: [String]) {
        guard let registration = PushRegistration(gateway: gateway, device: device, environment: environment),
              let envelope = PushEnvelope(pin: gateway, device: device, capabilities: capabilities) else { return nil }
        self.envelope = envelope
        self.environment = environment
        self.registration = registration
        self.device = device
    }

    static func revokeWhileDisabled() { PushRegistration.revokeWhileDisabled() }
    static func revokeOffline(gateway: String?, remoteDevice: String?) {
        guard let gateway, let remoteDevice, let environment = SignedPushEnvironment.current,
              let target = PushRegistration(gateway: gateway, device: PushPilot.hex(Data(SHA256.hash(data: Data(remoteDevice.utf8)))), environment: environment) else { return }
        target.requestRevocation()
    }

    static func retryRevocations() { PushRegistration.sweep() }

    deinit { renewal?.cancel() }

    private func seal(_ snapshot: String) -> String? {
        guard let frame = GatewayPush.shared.encryptedAlertFrame(snapshot: snapshot, subscription: subscription, environment: environment, previewKey: previewKey) else { return nil }
        return envelope.seal(frame)
    }

    // 用户主动停用才撤销；系统断线和后台挂起保留订阅。
    func endRegistration() -> String? {
        revision += 1
        renewal?.cancel()
        let snapshot = GatewayPush.shared.unregister()
        registration.requestRevocation()
        return seal(snapshot)
    }

    // 按顺序更新设备、活动与范围。测试、ACK 和注销也必须加密。
    func enqueue(_ snapshot: String, write: @escaping (String) -> Void, failed: @escaping (String) -> Void) {
        guard let fields = try? JSONSerialization.jsonObject(with: Data(snapshot.utf8)) as? [String: String],
              let type = fields["type"] else { return }
        if type == "push-register" || type == "push-unregister" {
            revision += 1
            renewal?.cancel()
            ready = false
            failure = nil
        }
        let previous = pending
        let version = revision
        pending = Task { [weak self] in
            await previous?.value
            guard let self, !Task.isCancelled else { return }
            if type != "push-unregister" {
                guard version == revision, AgentUserNotificationManager.shared.remoteNotificationsEnabled else { return }
            }
            switch type {
            case "push-register":
                var retryDelay = 300
                do {
                    async let grant = registration.update(snapshot)
                    if previewKey == nil {
                        let signer = envelope.signerBytes
                        previewKey = await Task.detached(priority: .utility) { [device, environment] in
                            PushPreview.prepare(signer: signer, device: device, environment: environment)
                        }.value
                        if previewKey == nil { LocalAppLog.shared.write("WARN APNs preview key unavailable") }
                    }
                    let confirmed = try await grant
                    guard version == revision, AgentUserNotificationManager.shared.remoteNotificationsEnabled else {
                        if !AgentUserNotificationManager.shared.remoteNotificationsEnabled {
                            PushRegistration.revokeWhileDisabled()
                        }
                        return
                    }
                    subscription = confirmed
                    ready = true
                    failure = nil
                } catch {
                    guard version == revision, AgentUserNotificationManager.shared.remoteNotificationsEnabled else { return }
                    let cause = error as NSError
                    retryDelay = PushRegistration.retryDelay(for: cause)
                    failure = "\(cause.domain) \(cause.code)"
                    ready = false
                }
                renewal?.cancel()
                let seconds = ready ? Int(GatewayPush.shared.renewalIntervalSeconds) : retryDelay
                renewal = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(seconds)) } catch { return }
                    guard self?.revision == version, AgentUserNotificationManager.shared.remoteNotificationsEnabled else { return }
                    self?.enqueue(snapshot, write: write, failed: failed)
                }
                guard ready else { return }
            case "push-unregister":
                renewal?.cancel()
                ready = false
                if let frame = seal(snapshot) { write(frame) }
                registration.requestRevocation()
                subscription = nil
                return
            default: break
            }
            guard let frame = seal(snapshot) else {
                if let id = fields["requestId"] { failed(id) }
                return
            }
            write(frame)
        }
    }
}

// 默认设置只保存账户摘要和待处理操作编号。过期的网络回包不能清除后续撤销。
@MainActor
struct PushRevocation {
    let defaults: UserDefaults
    let key: String

    init(account: URL, defaults: UserDefaults = .standard) {
        self.defaults = defaults
        key = "push.pendingRevoke." + PushPilot.hex(Data(SHA256.hash(data: Data(account.absoluteString.utf8))))
    }

    var pending: String? { defaults.string(forKey: key) }

    func request() { defaults.set(UUID().uuidString, forKey: key) }

    func complete(_ id: String?) {
        if let id, pending == id { defaults.removeObject(forKey: key) }
    }
}

// 与 WebSocket 生命周期分离。只向当前签名环境的固定 Worker 地址发送 App Attest 请求。
@MainActor
private struct PushRegistration {
    let gateway: String
    let device: String
    let environment: String
    let origin: String
    let account: URL
    private static let session = URLSession(configuration: .ephemeral, delegate: GatewayRedirectBlocker(), delegateQueue: nil)

    init?(gateway: String, device: String, environment: String) {
        let namespace = environment == "sandbox" ? "whaleness" : "whaleness-production"
        guard let origin = GatewayPush.shared.relayOrigin(environment: environment),
              let account = URL(string: "push-attest://\(namespace)/\(gateway)/\(device)") else { return nil }
        self.origin = origin
        self.environment = environment
        self.gateway = gateway
        self.device = device
        self.account = account
    }

    // 同一台设备的撤销与重新登记必须串行，避免旧的撤销覆盖新授权。
    private static var pending: [URL: (UUID, Task<String, Error>)] = [:]

    func update(_ snapshot: String, revocation: String? = nil) async throws -> String {
        let previous = Self.pending[account]?.1
        let intent = revocationState.pending
        let id = UUID()
        let task = Task {
            _ = await previous?.result
            if let revocation, revocation != revocationState.pending { return "" }
            if revocation == nil, let newer = revocationState.pending, newer != intent {
                throw CancellationError()
            }
            let answer = try await submit(snapshot)
            revocationState.complete(intent)
            return answer
        }
        Self.pending[account] = (id, task)
        defer { if Self.pending[account]?.0 == id { Self.pending[account] = nil } }
        return try await task.value
    }

    private var revocationState: PushRevocation { PushRevocation(account: account) }

    func requestRevocation() {
        revocationState.request()
        Self.sweep()
    }

    private static var sweeping = false
    private static var again = false
    private static var retry: Task<Void, Never>?

    static func revokeWhileDisabled() { sweep() }

    static func sweep() {
        guard let environment = SignedPushEnvironment.current else { return }
        if sweeping { again = true; return }
        sweeping = true
        retry?.cancel()
        Task {
            defer {
                sweeping = false
                if again { again = false; sweep() }
            }
            for (_, task) in Array(pending.values) { _ = await task.result }
            var retryDelay: Int?
            do {
                for account in try await SystemGatewayCredentialStore.shared.pushAccounts() {
                    let parts = account.pathComponents
                    guard parts.count == 3,
                          let target = Self(gateway: parts[1], device: parts[2], environment: environment),
                          target.account == account else { continue }
                    if !AgentUserNotificationManager.shared.remoteNotificationsEnabled && target.revocationState.pending == nil {
                        target.revocationState.request()
                    }
                    guard let marker = target.revocationState.pending else { continue }
                    do {
                        _ = try await target.update(GatewayPush.shared.unregister(), revocation: marker)
                    } catch {
                        retryDelay = min(retryDelay ?? 300, Self.retryDelay(for: error as NSError))
                    }
                }
            } catch { retryDelay = 300 }
            if let retryDelay {
                retry = Task {
                    do { try await Task.sleep(for: .seconds(retryDelay)) } catch { return }
                    sweep()
                }
            }
        }
    }

    // 限流后重新申请挑战，避免重放已经提交的签名。共用出口的设备错峰恢复。
    static func retryDelay(for error: NSError) -> Int {
        guard error.code == 429, ["push.challenge", "push.register"].contains(error.domain) else { return 300 }
        let wait = error.userInfo["retryAfter"] as? Int ?? 10
        return min(300, max(10, wait)) + Int.random(in: 1...15)
    }

    private func post(_ path: String, _ fields: [String: String], result: String) async throws -> String {
        var request = URLRequest(url: URL(string: origin + "/v2/" + path)!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 10
        request.httpBody = try JSONEncoder().encode(fields)
        let (data, response) = try await Self.session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              let value = try JSONDecoder().decode([String: String].self, from: data)[result] else {
            let http = response as? HTTPURLResponse
            let delay = http?.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init) ?? 10
            throw NSError(domain: "push." + path, code: http?.statusCode ?? 0, userInfo: ["retryAfter": delay])
        }
        return value
    }

    private struct Identity: Codable {
        let key: String
        var grant: String?
        var revoked: Bool?
        var recovery: String?
    }

    private func save(_ value: Identity) async throws {
        let bytes = try JSONEncoder().encode(value)
        try await SystemGatewayCredentialStore.shared.saveToken(String(decoding: bytes, as: UTF8.self), for: account)
    }

    private func submit(_ snapshot: String) async throws -> String {
        #if DEBUG && targetEnvironment(simulator)
        return try await enroll(snapshot, identity: nil)
        #else
        let stored = try await SystemGatewayCredentialStore.shared.loadToken(for: account)
        let identity = try stored.map { try JSONDecoder().decode(Identity.self, from: Data($0.utf8)) }
        let revoke = snapshot == GatewayPush.shared.unregister()
        if revoke && (identity == nil || identity?.revoked == true) { return "" }
        // 首次注册没有收到授权时，重新通过 Apple 证明身份。恢复凭据本身不能访问数据库。
        if let identity, identity.grant == nil {
            return try await enroll(snapshot, identity: nil, replacing: identity.recovery)
        }
        do {
            return try await enroll(snapshot, identity: identity)
        } catch let error as NSError {
            let gone = error.domain == "push.register" && error.code == 410
            let invalid = error.domain == DCError.errorDomain && error.code == DCError.Code.invalidKey.rawValue
            guard var old = identity, gone || invalid else { throw error }
            if gone && revoke {
                old.revoked = true
                try await save(old)
                return ""
            }
            // 只有明确丢失或失效才更换 App Attest 密钥。认证失败、超时、限流均保留原凭据。
            guard gone || old.recovery != nil else { throw error }
            return try await enroll(snapshot, identity: nil, replacing: old.recovery)
        }
        #endif
    }

    private func enroll(_ snapshot: String, identity: Identity?, replacing: String? = nil) async throws -> String {
        let revoking = snapshot == GatewayPush.shared.unregister()
        guard revoking || AgentUserNotificationManager.shared.remoteNotificationsEnabled else { throw CancellationError() }
        let challenge = try await post("challenge", ["gateway": gateway, "device": device, "apnsEnvironment": environment], result: "challenge")
        let key: String
        let recovery: String?
        #if DEBUG && targetEnvironment(simulator)
        guard let signer = DirectPushChannel.testSigner else { throw URLError(.userAuthenticationRequired) }
        key = "simulator"
        recovery = nil
        #else
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw URLError(.userAuthenticationRequired) }
        if let identity { key = identity.key }
        else { key = try await service.generateKey() }
        recovery = identity?.recovery ?? replacing ?? SymmetricKey(size: .bits256).withUnsafeBytes { PushPilot.hex(Data($0)) }
        #endif
        guard let payload = GatewayPush.shared.enrollmentPayload(environment: environment, gateway: gateway, device: device,
                keyId: key, challenge: challenge, snapshot: snapshot, subscription: identity?.grant,
                recovery: recovery) else {
            throw URLError(.badURL)
        }
        let data = Data(payload.utf8)
        let proof: String
        #if DEBUG && targetEnvironment(simulator)
        proof = try PushPilot.hex(signer.signature(for: data))
        #else
        let digest = Data(SHA256.hash(data: data))
        if identity != nil {
            proof = try await service.generateAssertion(key, clientDataHash: digest).base64EncodedString()
        } else {
            proof = try await service.attestKey(key, clientDataHash: digest).base64EncodedString()
        }
        // 先保存恢复凭据，再提交首次注册。后续续期丢失回包仍可用已有授权签署新挑战。
        if identity?.recovery == nil || identity?.revoked == true {
            try await save(Identity(key: key, grant: identity?.grant, revoked: false, recovery: recovery))
        }
        #endif
        let grant = try await post("register", ["payload": payload, "proof": proof], result: "subscription")
        #if !targetEnvironment(simulator)
        try await save(Identity(key: key, grant: grant, revoked: revoking, recovery: recovery))
        #endif
        return grant
    }
}
