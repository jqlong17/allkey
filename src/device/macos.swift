import CoreGraphics
import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Never reuse a v1 record. Earlier builds may have granted every app access.
private let service = "allkey-device-v2"
private let legacyService = "allkey-device-v1"
private let reenroll: Int32 = -3
private let failed: Int32 = -1
private let cancelled: Int32 = -2

// The login Keychain holds only the sealed record. The Secure Enclave enforces
// user presence on the private key operation even if the record is copied.
@available(macOS 14, *)
struct Binding: Codable {
    let key: Data
    let encapsulated: Data
    let ciphertext: Data

    init(_ password: Data, info: Data) throws {
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil)
        else { throw LAError(.authenticationFailed) }
        let privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        var sender = try HPKE.Sender(recipientKey: privateKey.publicKey,
            ciphersuite: .P256_SHA256_AES_GCM_256, info: info)
        key = privateKey.dataRepresentation
        encapsulated = sender.encapsulatedKey
        ciphertext = try sender.seal(password)
    }

    func open(info: Data, context: LAContext) throws -> Data {
        let privateKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: key, authenticationContext: context)
        var recipient = try HPKE.Recipient(privateKey: privateKey,
            ciphersuite: .P256_SHA256_AES_GCM_256, info: info, encapsulatedKey: encapsulated)
        return try recipient.open(ciphertext)
    }
}

func activeConsole(_ session: [String: Any]?) -> Bool {
    guard let session,
          session[kCGSessionOnConsoleKey] as? Bool == true,
          session[kCGSessionLoginDoneKey] as? Bool == true else { return false }
    // This optional lock hint is absent on an unlocked desktop on some releases.
    guard let locked = session["CGSSessionScreenIsLocked"] else { return true }
    return locked as? Bool == false
}

@_cdecl("allkey_active_console")
func activeConsoleNow() -> Int32 {
    activeConsole(CGSessionCopyCurrentDictionary() as? [String: Any]) ? 1 : 0
}

private func query(_ account: UnsafePointer<CChar>, _ name: String) -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword, kSecAttrService: name,
     kSecAttrAccount: String(cString: account)]
}

func bindingItem(_ account: UnsafePointer<CChar>, _ record: Data) -> [CFString: Any] {
    // SecItemAdd supplies the caller-restricted default ACL, including the owner ACL.
    var item = query(account, service)
    item[kSecValueData] = record
    return item
}

private func lookup(_ account: UnsafePointer<CChar>, _ name: String, returning: CFString,
                    into result: inout CFTypeRef?) -> OSStatus {
    let silent = LAContext()
    silent.interactionNotAllowed = true
    var search = query(account, name)
    search[returning] = true
    search[kSecUseAuthenticationContext] = silent
    return SecItemCopyMatching(search as CFDictionary, &result)
}

private func legacyStatus(_ account: UnsafePointer<CChar>) -> Int32 {
    var result: CFTypeRef?
    switch lookup(account, legacyService, returning: kSecReturnAttributes, into: &result) {
    case errSecSuccess: return reenroll
    case errSecItemNotFound: return 0
    default: return failed
    }
}

@_cdecl("allkey_device_status")
func status(_ account: UnsafePointer<CChar>) -> Int32 {
    let legacy = legacyStatus(account)
    guard legacy == 0 else { return legacy }
    var result: CFTypeRef?
    switch lookup(account, service, returning: kSecReturnAttributes, into: &result) {
    case errSecSuccess: return 1
    case errSecItemNotFound: return 0
    default: return failed
    }
}

@_cdecl("allkey_device_revoke")
func revoke(_ account: UnsafePointer<CChar>) -> Int32 {
    for name in [legacyService, service] {
        switch SecItemDelete(query(account, name) as CFDictionary) {
        case errSecSuccess, errSecItemNotFound: continue
        default: return failed
        }
    }
    return 0
}

@_cdecl("allkey_device_enroll")
func enroll(_ account: UnsafePointer<CChar>, _ bytes: UnsafePointer<UInt8>, _ count: Int) -> Int32 {
    guard #available(macOS 14, *), SecureEnclave.isAvailable, activeConsoleNow() == 1 else { return failed }
    return autoreleasepool {
        let info = Data((service + String(cString: account)).utf8)
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = "Enable device unlock for this allkey vault until revoked"
        defer { context.invalidate() }
        var password = Data(bytes: bytes, count: count)
        defer { password.resetBytes(in: 0..<password.count) }
        do {
            let binding = try Binding(password, info: info)
            var check = try binding.open(info: info, context: context)
            defer { check.resetBytes(in: 0..<check.count) }
            guard check == password, activeConsoleNow() == 1 else { return failed }
            let item = bindingItem(account, try PropertyListEncoder().encode(binding))
            return SecItemAdd(item as CFDictionary, nil) == errSecSuccess ? 0 : failed
        } catch { return failure(error) }
    }
}

@_cdecl("allkey_device_unlock")
func unlock(_ account: UnsafePointer<CChar>, _ reason: UnsafePointer<CChar>,
            _ bytes: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    guard #available(macOS 14, *), SecureEnclave.isAvailable, activeConsoleNow() == 1 else { return failed }
    return autoreleasepool {
        let legacy = legacyStatus(account)
        guard legacy == 0 else { return legacy }
        var result: CFTypeRef?
        guard lookup(account, service, returning: kSecReturnData, into: &result) == errSecSuccess,
              let record = result as? Data else { return failed }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = String(cString: reason)
        defer { context.invalidate() }
        do {
            let binding = try PropertyListDecoder().decode(Binding.self, from: record)
            let info = Data((service + String(cString: account)).utf8)
            var password = try binding.open(info: info, context: context)
            defer { password.resetBytes(in: 0..<password.count) }
            guard activeConsoleNow() == 1, !password.isEmpty, password.count <= capacity else { return failed }
            return Int32(password.copyBytes(to: UnsafeMutableBufferPointer(start: bytes, count: capacity)))
        } catch { return failure(error) }
    }
}

private func failure(_ error: Error) -> Int32 {
    let e = error as NSError
    if (e.domain == LAError.errorDomain && [LAError.userCancel, .appCancel, .systemCancel].contains(LAError.Code(rawValue: e.code)))
        || (e.domain == NSOSStatusErrorDomain && e.code == errSecUserCanceled) {
        return cancelled
    }
    return failed
}
