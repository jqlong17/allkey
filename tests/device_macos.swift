// Use an ephemeral key and never open a system dialog or write to Keychain.
import CoreGraphics
import CryptoKit
import Foundation
import LocalAuthentication
import Security

@main
struct CheckDevice {
    static func main() throws {
        let item = bindingItem("test-vault", Data())
        precondition(item[kSecAttrService] as? String == "allkey-device-v2")
        precondition(item[kSecAttrAccess] == nil)

        var session: [String: Any] = [kCGSessionOnConsoleKey: true, kCGSessionLoginDoneKey: true]
        precondition(!activeConsole(nil) && !activeConsole([:]))
        precondition(activeConsole(session))
        session["CGSSessionScreenIsLocked"] = true
        precondition(!activeConsole(session))
        session["CGSSessionScreenIsLocked"] = "unknown"
        precondition(!activeConsole(session))
        session["CGSSessionScreenIsLocked"] = false
        precondition(activeConsole(session))
        session[kCGSessionOnConsoleKey] = false
        precondition(!activeConsole(session))

        if let current = CGSessionCopyCurrentDictionary() as? [String: Any],
           current["CGSSessionScreenIsLocked"] as? Bool == true {
            // A locked Mac can report an available SEP but refuse key creation.
            precondition(!activeConsole(current))
            print("Locked console rejected. Skipping hardware key creation.")
            return
        }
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
