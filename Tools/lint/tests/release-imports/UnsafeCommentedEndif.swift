// SPDX-License-Identifier: MIT
// Negative fixture: a comment after the closing directive must not hide the import that follows it.
#if DEBUG
import Foundation
#endif // DEBUG
import WGEXDaemonCoreTesting
