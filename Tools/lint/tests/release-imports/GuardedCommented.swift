// SPDX-License-Identifier: MIT
// Clean fixture: comments after the directives must not make a guarded import look like a Release import.
#if DEBUG || WGEX_LAB_BUILD // test builds
import WGEXTesting
#elseif os(macOS) // Release
import Foundation
#else // Release
import Foundation
#endif // DEBUG
