// SPDX-License-Identifier: MIT
import Foundation

/// What WGEX does with an `MTU` line. A value never blocks an import: one the tunnel can apply is kept as written, and one it
/// cannot is replaced by the nearest value it can (the written text stays in the stored original).
///
/// The limits are the ones the platforms really enforce. The Mac service refuses a tunnel device below 1280 when the tunnel has
/// an IPv6 address and below 576 when it has IPv4 only (`SystemTunnelDevice.configure`), and it never sets more than 1500
/// (`UnderlayMonitorModel.mtu`). iPhone and iPad tunnels follow the same bounds, so every platform reads the file the same way.
public enum TunnelMTU {
    /// The range most networks use; a value outside it is applied but called unusual.
    public static let usual: ClosedRange<UInt16> = 1280 ... 1500
    public static let ceiling: UInt16 = 1500

    /// The smallest MTU the tunnel can apply: 1280 for IPv6, 576 for IPv4 only.
    public static func floor(hasIPv6Address: Bool) -> UInt16 {
        hasIPv6Address ? 1280 : 576
    }

    public struct Resolution: Sendable, Hashable {
        /// What the line said. nil when the line is empty, which wg-quick reads as no MTU.
        public let written: UInt?
        /// What WGEX uses. nil means automatic.
        public let value: UInt16?
        /// True when `value` differs from what was written.
        public var isAdjusted: Bool {
            guard let written else { return false }
            return value.map { UInt($0) } != written
        }

        /// True when the value is applied as written but is outside the usual range.
        public var isUnusual: Bool { !isAdjusted && value.map { !TunnelMTU.usual.contains($0) } == true }
    }

    /// Reads the text of an `MTU` value. wg-quick passes the text to the system unchanged, so only a plain decimal number means
    /// anything: nil for anything else. Empty text is no MTU. A number too large for the field is read as the largest one.
    public static func resolve(text: String, hasIPv6Address: Bool) -> Resolution? {
        let trimmed = text.trimmingCharacters(in: [" ", "\t"])
        guard !trimmed.isEmpty else { return Resolution(written: nil, value: nil) }
        guard trimmed.utf8.allSatisfy({ (48 ... 57).contains($0) }) else { return nil }
        let written = trimmed.utf8.reduce(UInt(0)) { min($0 * 10 + UInt($1 - 48), 1 << 20) }
        return resolve(written: written, hasIPv6Address: hasIPv6Address)
    }

    public static func resolve(written: UInt, hasIPv6Address: Bool) -> Resolution {
        // 0 is not a size. Other WireGuard apps read it as "choose for me", and so does WGEX.
        guard written > 0 else { return Resolution(written: written, value: nil) }
        let low = floor(hasIPv6Address: hasIPv6Address)
        let value = UInt16(min(max(written, UInt(low)), UInt(ceiling)))
        return Resolution(written: written, value: value)
    }

    /// The warning for a value WGEX changed, or applies as written but calls unusual; nil when there is nothing to say.
    public static func warning(_ resolution: Resolution, line: Int? = nil) -> ConfigDiagnostic? {
        if resolution.isAdjusted, let written = resolution.written {
            return ConfigDiagnostic(
                severity: .warning, code: .adjustedMTU, line: line, message: UserStrings.mtuAdjusted(
                    written: written,
                    to: resolution.value,
                ),
            )
        }
        if resolution.isUnusual, let value = resolution.value {
            return ConfigDiagnostic(severity: .warning, code: .unusualMTU, line: line, message: UserStrings.mtuUnusual(value))
        }
        return nil
    }
}
