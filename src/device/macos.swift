import CryptoKit
import Foundation
import LocalAuthentication
import Security

private let service = "allkey-device-v1"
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

private func query(_ account: UnsafePointer<CChar>) -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
     kSecAttrAccount: String(cString: account)]
}

// The record is already sealed to the Secure Enclave, which enforces Touch ID.
// Refuse to bind the record's Keychain ACL to the ad-hoc binary's CDHash, or every
// rebuild/release would ask for the login keychain password before Touch ID.
private func permissiveAccess() -> SecAccess? {
    var access: SecAccess?
    guard SecAccessCreate(service as CFString, nil, &access) == errSecSuccess,
          let access else { return nil }
    var list: CFArray?
    guard SecAccessCopyACLList(access, &list) == errSecSuccess,
          let list else { return nil }
    for index in 0..<CFArrayGetCount(list) {
        let acl = unsafeBitCast(CFArrayGetValueAtIndex(list, index), to: SecACL.self)
        var apps: CFArray?
        var description: CFString?
        var prompt = SecKeychainPromptSelector(rawValue: 0)
        guard SecACLCopyContents(acl, &apps, &description, &prompt) == errSecSuccess,
              let description,
              SecACLSetContents(acl, nil, description, []) == errSecSuccess
        else { return nil }
    }
    return access
}

private func lookup(_ account: UnsafePointer<CChar>, returning: CFString,
                    into result: inout CFTypeRef?) -> OSStatus {
    let silent = LAContext()
    silent.interactionNotAllowed = true
    var search = query(account)
    search[returning] = true
    search[kSecUseAuthenticationContext] = silent
    return SecItemCopyMatching(search as CFDictionary, &result)
}

@_cdecl("allkey_device_status")
func status(_ account: UnsafePointer<CChar>) -> Int32 {
    var result: CFTypeRef?
    switch lookup(account, returning: kSecReturnAttributes, into: &result) {
    case errSecSuccess: return 1
    case errSecItemNotFound: return 0
    default: return failed
    }
}

@_cdecl("allkey_device_revoke")
func revoke(_ account: UnsafePointer<CChar>) -> Int32 {
    switch SecItemDelete(query(account) as CFDictionary) {
    case errSecSuccess, errSecItemNotFound: return 0
    default: return failed
    }
}

@_cdecl("allkey_device_enroll")
func enroll(_ account: UnsafePointer<CChar>, _ bytes: UnsafePointer<UInt8>, _ count: Int) -> Int32 {
    guard #available(macOS 14, *), SecureEnclave.isAvailable else { return failed }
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
            guard check == password else { return failed }
            var item = query(account)
            item[kSecValueData] = try PropertyListEncoder().encode(binding)
            guard let access = permissiveAccess() else { return failed }
            item[kSecAttrAccess] = access
            return SecItemAdd(item as CFDictionary, nil) == errSecSuccess ? 0 : failed
        } catch { return failure(error) }
    }
}

@_cdecl("allkey_device_unlock")
func unlock(_ account: UnsafePointer<CChar>, _ reason: UnsafePointer<CChar>,
            _ bytes: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    guard #available(macOS 14, *), SecureEnclave.isAvailable else { return failed }
    return autoreleasepool {
        var result: CFTypeRef?
        guard lookup(account, returning: kSecReturnData, into: &result) == errSecSuccess,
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
            guard !password.isEmpty, password.count <= capacity else { return failed }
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
