// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation

internal extension WGEXCLICore {
    func usage(json: Bool) -> CLIResult {
        render(
            ["error": "usage"],
            json: json,
            text: "usage: wgex status|doctor|list|up <tunnel>|down [tunnel] [--json]\n"
                + "       wgex on-demand <tunnel> on|off [--json]\n"
                + "       wgex boot-intent <tunnel> on|off [--json]\n"
                + "       wgex killswitch <tunnel> on|off [--json]\n"
                + "       wgex export <tunnel> [--out FILE] [--json]            (no private key; to standard output without --out)\n"
                + "       wgex export <tunnel> --with-keys | wgex export --all  (opens WGEX's export sheet; you finish there)\n"
                + "       wgex import FILE.conf|FILE.zip [--dry-run] [--json]\n"
                + "       wgex cutover start <tunnel> --confirm-within <60s..60m> [--json]\n"
                + "       wgex cutover confirm|abort|status [--json]\n"
                + "       wgex signin status|extend|end [--json]                (the sign-in window; extend is allowed once)\n"
                + "       wgex uninstall [--purge] [--yes] [--json]\n"
                + "<tunnel> is a tunnel's exact name or its UUID (wgex list shows both). A name two tunnels share is refused.\n"
                + "Exit codes: 0 done; 1 daemon unavailable; 2 usage; 3 WGEX is not running (import, export, killswitch);\n"
                + "  4 authorisation refused, or this command is older than the background service (appTooOld);\n"
                + "  10 declined (in the terminal or in the app, or ignored for ten minutes after a refusal;\n"
                + "     for signin extend: no window is open, or it was already extended);\n"
                + "  21 no such tunnel or file; 22 name matches more than one tunnel;\n"
                + "  23 a file could not be read or written; 24 import refused: nothing in the file can be added;\n"
                + "  25 the app could not do it, did not answer, or its answer did not match what is saved;\n"
                + "  19 uninstall cleanup step failed (names the step; rerun resumes);\n"
                + "  20 uninstall result unknown (rerun)\n"
                + "  12 protection or stop result unknown: the daemon did not confirm it. Run wgex status; once it answers,\n"
                + "     repeat wgex down if the tunnel is still up\n"
                + "  18 stop accepted but teardown incomplete: the tunnel is not confirmed down. Run wgex status,\n"
                + "     and repeat wgex down until the phase is idle\n"
                + "Errors go to standard error, except with --json, where they are on standard output.\n"
                + "A start (up) acknowledgement is a request, not proof of protection; wgex status shows phase and protection.\n"
                + "Secrets for up and cutover start, when absent from the daemon store:\n"
                + "  owner: app secrets handoff; non-owner (including root): unauthorised (exit 4)\n"
                + "  no app: secretsUnavailable (exit 3); silent app: timedOut (exit 8)\n"
                + "export without --with-keys writes no key and needs no app; add --out FILE to write a new file (it never replaces one).\n"
                + "Keys are only ever exported inside WGEX: --with-keys and --all open its export sheet and write nothing themselves.\n"
                + "killswitch on is applied by the running WGEX app; killswitch off asks you in the app (it says a program asked).\n"
                + "import sends the file to the running WGEX app, which shows its own review. These need your keys and saved tunnels,\n"
                +
                "which this tool cannot reach, so they need WGEX running and do not work under sudo. import --dry-run and list work without it.\n",
            code: 2,
        )
    }
}
