import CryptoKit
import CommonCrypto
import Security
func legacy(_ data: Data) {
    var md5 = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
    CC_MD5([UInt8](data), CC_LONG(data.count), &md5)
    var sha1 = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
    CC_SHA1([UInt8](data), CC_LONG(data.count), &sha1)
    let alg = kCCAlgorithmDES
    let rc4 = kCCAlgorithmRC4
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                                kSecAttrKeySizeInBits as String: 2048]
    var err: Unmanaged<CFError>?
    let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err)
    let ecAttrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]
    _ = ecAttrs
    let x = Curve25519.KeyAgreement.PrivateKey()
    let p = P256.Signing.PrivateKey()
    let weak = Insecure.MD5.hash(data: data)
    let weak2 = Insecure.SHA1.hash(data: data)
    _ = alg; _ = rc4; _ = key; _ = x; _ = p; _ = weak; _ = weak2
}
