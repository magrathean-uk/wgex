// SPDX-License-Identifier: MIT
import Security

/// A uniquely owned WireGuard preshared key, never Codable or printable.
public struct PresharedKey: ~Copyable, Sendable {
    private let bytes: SecretBytes

    public init(bytes: consuming SecretBytes) throws(KeyError) {
        guard bytes.count == PublicKey.byteCount else { throw .invalidLength(bytes.count) }
        self.bytes = consume bytes
    }

    public init(parsing source: borrowing SecretBytes, encoding: KeyEncoding = .raw) throws(KeyError) {
        bytes = try KeyMaterial.decode(source, encoding: encoding)
    }

    public func encode(into destination: inout SecretBytes, encoding: KeyEncoding = .raw) throws(KeyError) {
        try KeyMaterial.encode(bytes, into: &destination, encoding: encoding)
    }

    /// Generates an independent, nonzero WireGuard PSK in a wiped buffer.
    public static func generate() throws(KeyError) -> PresharedKey {
        try generate { buffer in
            guard let baseAddress = buffer.baseAddress else { return false }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, baseAddress) == errSecSuccess
        }
    }

    package static func generate(
        filling fill: (UnsafeMutableRawBufferPointer) -> Bool,
    ) throws(KeyError) -> PresharedKey {
        let secret: SecretBytes
        do {
            var buffer = try SecretBytes(zeroedCount: PublicKey.byteCount)
            guard buffer.withUnsafeMutableBytes(fill),
                  buffer.withUnsafeBytes({ $0.contains { $0 != 0 } })
            else { throw KeyError.randomSourceFailed }
            secret = consume buffer
        } catch let error as SecretBytesError { throw .buffer(error) }
        catch { throw .randomSourceFailed }
        return try PresharedKey(bytes: consume secret)
    }
}
