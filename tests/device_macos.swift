// Use an ephemeral key and never open a system dialog or write to Keychain.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

@main
struct CheckDevice {
    static func main() throws {
        guard #available(macOS 14, *), SecureEnclave.isAvailable else { return }
        let secret = Data("synthetic test passphrase".utf8)
        let info = Data("temporary test vault".utf8)
        let binding = try Binding(secret, info: info)
        let record = try PropertyListEncoder().encode(binding)
        precondition(record.range(of: secret) == nil)
        let copy = try PropertyListDecoder().decode(Binding.self, from: record)
        let context = LAContext()
        context.interactionNotAllowed = true
        do {
            _ = try copy.open(info: info, context: context)
            fatalError("Silent decryption must be impossible")
        } catch {
            let e = error as NSError
            guard (e.domain == LAError.errorDomain && e.code == LAError.notInteractive.rawValue)
                || (e.domain == NSOSStatusErrorDomain && e.code == errSecInteractionNotAllowed)
            else { throw error }
        }
    }
}
