// SPDX-License-Identifier: MIT
// Negative fixture: a comment after the else directive must not hide the Release import below it.
#if DEBUG
import Foundation
#else // Release
import WGEXTesting
#endif
