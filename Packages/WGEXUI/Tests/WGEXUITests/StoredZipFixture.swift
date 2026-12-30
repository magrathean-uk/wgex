// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation

    /// Writes the archives of the Mac import suites.
    internal enum StoredZipFixture {
        /// A stored (uncompressed) archive of `(name, payload)` entries.
        internal static func data(_ entries: [(String, [UInt8])]) -> Data {
            var local = Data(), central = Data()
            func u16(_ value: Int, _ data: inout Data) {
                data.append(UInt8(truncatingIfNeeded: value)); data.append(UInt8(truncatingIfNeeded: value >> 8))
            }
            func u32(_ value: Int, _ data: inout Data) {
                u16(value & 0xFFFF, &data); u16((value >> 16) & 0xFFFF, &data)
            }
            for (name, payload) in entries {
                var crc = UInt32.max
                for byte in payload {
                    crc ^= UInt32(byte)
                    for _ in 0 ..< 8 {
                        crc = crc & 1 == 0 ? crc >> 1 : (crc >> 1) ^ 0xEDB8_8320
                    }
                }
                crc = ~crc
                let nameBytes = Array(name.utf8), offset = local.count
                u32(0x0403_4B50, &local); u16(20, &local); u16(0, &local); u16(0, &local); u32(0, &local)
                u32(Int(crc), &local); u32(payload.count, &local); u32(payload.count, &local)
                u16(nameBytes.count, &local); u16(0, &local)
                local.append(contentsOf: nameBytes); local.append(contentsOf: payload)
                u32(0x0201_4B50, &central); u16(20, &central); u16(20, &central); u16(0, &central); u16(0, &central)
                u32(0, &central); u32(Int(crc), &central); u32(payload.count, &central); u32(payload.count, &central)
                u16(nameBytes.count, &central); u16(0, &central); u16(0, &central); u16(0, &central); u16(0, &central)
                u32(0, &central); u32(offset, &central); central.append(contentsOf: nameBytes)
            }
            let start = local.count; local.append(central)
            u32(0x0605_4B50, &local); u16(0, &local); u16(0, &local)
            u16(entries.count, &local); u16(entries.count, &local)
            u32(central.count, &local); u32(start, &local); u16(0, &local)
            return local
        }
    }
#endif
