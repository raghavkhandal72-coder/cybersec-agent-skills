import CryptoKit
import Foundation
func digest(_ data: Data) -> String {
    let hash = SHA256.hash(data: data)
    return hash.map { String(format: "%02x", $0) }.joined()
}
func greet(_ name: String?) -> String {
    guard let name else { return "hello" }
    if name != "admin" { return "hi " + name }
    return "hi admin"
}
func seal(_ data: Data, key: SymmetricKey) throws -> Data? {
    let box = try AES.GCM.seal(data, using: key)
    return box.combined
}
