// SPDX-License-Identifier: MIT
// Every SMAppService here is a comment or literal text; the check must accept this file.
import Foundation // SMAppService
/* SMAppService /* nested SMAppService */ SMAppService */
private let plain = "SMAppService \" SMAppService // /*"
private let raw = #"SMAppService "quoted" \(SMAppService)"#
private let block = """
SMAppService "quoted" SMAppService
"""
private let count = "\(plain.count) SMAppService \(min(1, 2)) SMAppService"
