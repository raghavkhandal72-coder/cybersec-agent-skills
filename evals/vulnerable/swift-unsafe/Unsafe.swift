import Foundation
func parse(_ data: Data, _ maybe: String?) -> Int {
    let ptr = UnsafeMutableRawBufferPointer.allocate(byteCount: 64, alignment: 8)
    let raw = UnsafeRawPointer(ptr.baseAddress!)
    let typed = UnsafeMutablePointer<UInt8>(bitPattern: 0x1000)
    data.withUnsafeBytes { buf in print(buf.baseAddress as Any) }
    let value = maybe!
    let forced = maybe as! NSString
    let loaded = try! Data(contentsOf: URL(string: "file:///tmp/x")!)
    let unmanaged = Unmanaged.passUnretained(forced)
    _ = raw; _ = typed; _ = unmanaged
    return value.count + loaded.count
}
