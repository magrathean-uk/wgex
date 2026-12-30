// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Testing
    @testable import WGEXUI

    /// The line the Settings row offers is pasted into a shell, so a path with spaces, quotes or shell syntax in it must stay
    /// one inert word. It is run here through a real shell, with `echo` standing in for the privileged commands.
    @Suite(.timeLimit(.minutes(1)))
    private struct CommandLineToolLinkTests {
        @Test(arguments: [
            "/Applications/WGEX.app/Contents/Helpers/wgex",
            "/Users/Jo Smith/Apps/WGEX.app/Contents/Helpers/wgex",
            "/Users/O'Neil/WGEX.app/Contents/Helpers/wgex",
            "/tmp/$(touch pwned)/`touch pwned`/a;b&c|d\"e\\f/wgex",
        ])
        func `the tool path stays one word in the shell`(_ path: String) throws {
            let scratch = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgex-word-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: scratch) }
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.currentDirectoryURL = scratch
            // `printf %s` alone repeats its format, so a path split into several words would print the same: count them first.
            let script = "set -- " + CommandLineToolLink.shellWord(path) + "; [ \"$#\" -eq 1 ] || exit 64; printf %s \"$1\""
            process.arguments = ["-c", script]
            let pipe = Pipe()
            process.standardOutput = pipe
            try process.run()
            let output = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            #expect(process.terminationReason == .exit && process.terminationStatus == 0)
            #expect(String(decoding: output, as: UTF8.self) == path)
            #expect(!FileManager.default.fileExists(atPath: scratch.appendingPathComponent("pwned").path))
        }

        @Test
        func `the line is pinned to the fixed link and never overwrites`() {
            let line = CommandLineToolLink.command(toolPath: "/Applications/WGEX.app/Contents/Helpers/wgex")
            #expect(
                line == "if [ -e '/usr/local/bin/wgex' ] || [ -L '/usr/local/bin/wgex' ]; then echo '/usr/local/bin/wgex already exists; "
                    + "nothing changed'; else sudo mkdir -p '/usr/local/bin' && sudo ln -sh '/Applications/WGEX.app/Contents/Helpers/wgex' "
                    + "'/usr/local/bin/wgex'; fi",
            )
            #expect(!line.contains(" -f") && !line.contains("-sf"))
            #expect(CommandLineToolLink.toolPath(inBundle: URL(fileURLWithPath: "/Applications/WGEX.app"))
                == "/Applications/WGEX.app/Contents/Helpers/wgex")
        }

        /// Run for real (with `sudo` as a plain function), the line changes nothing when the name is taken in any form, and
        /// above all does not follow a link to a folder and create the link inside it, which plain `ln -s` does as root.
        @Test
        func `the line stops when the name is a file, a folder or a link to a folder, and links when it is free`() throws {
            let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgex-link-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: root) }
            let bin = root.appendingPathComponent("bin", isDirectory: true)
            let victim = root.appendingPathComponent("victim", isDirectory: true)
            try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: victim, withIntermediateDirectories: true)
            let tool = root.appendingPathComponent("wgex-tool").path
            func run(_ link: URL) throws -> Int32 {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/bin/sh")
                process.arguments = ["-c", "sudo() { \"$@\"; }; " + CommandLineToolLink.command(toolPath: tool, link: link.path)]
                process.standardOutput = FileHandle.nullDevice
                try process.run(); process.waitUntilExit()
                return process.terminationStatus
            }
            let file = bin.appendingPathComponent("a"), folder = bin.appendingPathComponent("b"), toFolder = bin.appendingPathComponent("c")
            try Data("mine".utf8).write(to: file)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(at: toFolder, withDestinationURL: victim)
            for taken in [file, folder, toFolder] { #expect(try run(taken) == 0) }
            #expect(try Data(contentsOf: file) == Data("mine".utf8))
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
            #expect(try FileManager.default.contentsOfDirectory(atPath: victim.path).isEmpty)
            #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: toFolder.path)) == victim.path)

            let free = bin.appendingPathComponent("free")
            #expect(try run(free) == 0)
            #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: free.path)) == tool)
        }
    }
#endif
