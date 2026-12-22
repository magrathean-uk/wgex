// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if DEBUG
    import Darwin
    import WGEXAppComposition

    /// Debug builds only. `-WGEXTerminateAfter <save point>` ends the app abruptly right after that durable step of a
    /// profile save or deletion, so a device sitting can prove "terminate after each step, reopen twice" (docs/acceptance).
    /// The step names are `SavePoint`'s cases: intentWritten, keysStored, documentSaved, installed, committed, retired,
    /// deletionIntentWritten. A name that is not one of them is ignored. Release builds contain none of this.
    internal enum DebugTermination {
        internal static let argument = "-WGEXTerminateAfter"

        internal static func savePoint(arguments: [String]) -> MobileProfileRepository.SavePoint? {
            guard let index = arguments.firstIndex(of: argument), arguments.indices.contains(index + 1) else { return nil }
            return switch arguments[index + 1] {
            case "intentWritten": .intentWritten
            case "keysStored": .keysStored
            case "documentSaved": .documentSaved
            case "installed": .installed
            case "committed": .committed
            case "retired": .retired
            case "deletionIntentWritten": .deletionIntentWritten
            default: nil
            }
        }

        /// The hook for `MobileProfileRepository.crashPoint`: no clean-up, no atexit handlers, like a killed process.
        internal static func hook(arguments: [String]) -> ((MobileProfileRepository.SavePoint) throws -> Void)? {
            guard let target = savePoint(arguments: arguments) else { return nil }
            return { point in
                if point == target { _exit(0) }
            }
        }
    }
#endif
