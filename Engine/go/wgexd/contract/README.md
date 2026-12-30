# Portable daemon contract

The Go contract defines portable JSON messages. The Mac service does not use them: its XPC messages are Swift binary property lists, and a bridge between the two, which does not exist, would have to translate them. Operation bodies are domain-owned JSON objects. Secret bytes and native authorisation tokens travel separately, after authentication and authorisation, and never belong in fixtures or control messages. The authenticated connection supplies the owner. Nil expected revision means CAS creation; a zero revision is distinct. Generation fences protect mutations and effect completions.

Fixtures are JSON objects with `version` (currently 1), `name`, `domain`, `input` and `expected`. Domain owners define the two value shapes and reject unknown fixture versions. Example:

```json
{"version":1,"name":"new profile","domain":"registry","input":{"profileID":"synthetic","expectedRevision":null},"expected":{"revision":1}}
```

## Capability and failure matrix

Capabilities are discovered and verified at runtime. The following describes the planned adapter route, not a claim that an adapter exists or that protection has been established.

| Capability | Linux | Windows | macOS | Refusal or uncertainty |
| --- | --- | --- | --- | --- |
| Tunnel, routes, endpoint pin | TUN and rtnetlink | Wintun and IP Helper | utun and route socket | unsupported platform, system, timeout, not owned |
| DNS, split DNS | resolved; explicitly managed file fallback only for whole tunnel | DNS Client rules and interface DNS | SystemConfiguration | unsupported for unavailable split DNS; protection unknown on failed qualification |
| Underlay resolution | scoped resolver | scoped resolver | scoped resolver | no answer, timeout, system |
| Filter, persistent block | nftables | WFP | pf | unsupported, system, timeout, not owned; protection unknown on failed verification |
| State, secrets | protected service files | DPAPI and ACLs | existing secure state and Keychain | system, timeout, not owned |
| Local IPC | authenticated Unix socket | authenticated local named pipe | authenticated XPC shim | unauthorised, malformed, too large, unsupported version, rate or subscription limit |

Adapters return typed failures without native error text. Unsupported maps to `HostUnsupportedPlatform`; degradation that prevents verification maps to `ProtectionUnknown`; ownership, timeout, no-answer and generic effect failures map to `PortNotOwned`, `PortTimedOut`, `PortNoAnswer` and `PortSystem`. Admission also returns the Swift protocol's specific refusal codes, including stale generation, revision conflict, recovery and cutover fences. Failure to qualify a capability never implies a protected status.
