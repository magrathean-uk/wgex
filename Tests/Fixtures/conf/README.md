# `.conf` test vectors

Standard wg-quick files built from the keys in `../keys/` (all test fixtures,
see `../keys/README.md`). Addresses use documentation ranges (`192.0.2.0/24`,
`2001:db8::/32`), `example.test` and private `10.77.0.0/16` / `fd77:77::/32`
space, so nothing here can reach a real network. Each file starts with
`# WGEX TEST FIXTURE - NOT A REAL KEY`.

| File | Client key | Purpose | Expected result |
|---|---|---|---|
| `single-peer-full-tunnel.conf` | client1 | one peer, PSK, `0.0.0.0/0`, DNS, keepalive 25, IPv4 endpoint | accepted; full-tunnel IPv4 |
| `multi-peer-split.conf` | client1 | two peers, split `AllowedIPs`, hostname endpoint and IPv4 endpoint, `ListenPort`, `MTU`, two DNS servers | accepted; split tunnel; one peer without PSK |
| `ipv6-dual-stack.conf` | client2 | dual-stack `Address` and `DNS`, `0.0.0.0/0, ::/0`, bracketed IPv6 endpoint, `MTU` 1380 | accepted |
| `with-hooks-rejected.conf` | client1 | `PostUp` and `PreDown` shell hooks (harmless `echo`) | accepted with ignored-setting warnings; nothing is executed |
| `amnezia-fields-rejected.conf` | client1 | Amnezia fields `Jc Jmin Jmax S1 S2 H1 H2 H3 H4` | rejected as non-standard fields |
| `crlf-bom.conf` | client1 | UTF-8 BOM (`EF BB BF`) and CRLF line endings, otherwise equal to a simple full-tunnel file | accepted; BOM and CR are not part of any value |
| `comments-and-whitespace.conf` | client1 | mixed-case section and key names, no spaces around `=`, leading whitespace, trailing `#` comment, blank lines, spaces around the `,` in `AllowedIPs` | accepted; keys and values parsed exactly |
| `server-two-peers.conf` | server | server side for the test peer: two peers (client1 with PSK, client2 dual-stack) | accepted; used with `testpeer --key-file` |

"Accepted" and "rejected" describe the WGEX configuration pipeline (ADR-007);
parser tickets (P2-03) turn these into assertions. The `.conf` files are not
scanned by the secret scanner (it scans Swift, Go and YAML sources) and the
keys inside are fixtures.

M1-14: `interop-repeated-{address,dns,allowedips}.conf` accumulate values in file order.
`interop-ignored-{fwmark,saveconfig}.conf` are accepted with `warning/unsupportedSetting` diagnostics that explain what to do
instead. `interop-ignored-table.conf` (`Table = auto`) is the default and produces no diagnostic.
`interop-ignored-{preup,postup,predown,postdown}.conf` and `with-hooks-rejected.conf` are accepted with `warning/ignoredHook`
diagnostics. Importing executes and applies nothing; their text is kept verbatim in `TunnelProfile.hooks` with a stable consent
hash. A hook runs only on the Mac, after the person and an administrator agree to that exact text. The legacy
`with-hooks-rejected.conf` filename is retained for corpus compatibility.

P1 parser fixtures:

| File | Purpose | Expected result |
|---|---|---|
| `hooks-classified.conf` | one hook of each class: convertible DNS and route lines, Linux-only tools, an unconvertible command | accepted; one `ignoredHook` warning per line, classified `convertible` (with proposed native setting), `linuxOnly` or `notConvertible` |
| `table-off.conf` | `Table = off` | accepted; `interface.installsNoRoutes` is true, no warning |
| `no-dns.conf` | no `DNS` line | accepted with `warning/missingDNS` |
| `amnezia-i-fields-rejected.conf` | AmneziaWG `I1`/`I2` fields | rejected; the error names the variant (`ConfigDiagnostic.variant == .amneziaWG`) |

Every accepted fixture exports its retained original byte for byte and re-imports to the same profile (`ImportDiagnosticsTests`).

Odd but valid files, and files that stay refused (`ImportOddFilesTests`):

| File | Purpose | Expected result |
|---|---|---|
| `no-address.conf` | no `Address` line | parsed; the review (Mac, `wgex import`) offers it with "Needs an address before it can connect" and adds a tunnel to finish; refused where a tunnel must be complete to be saved |
| `empty-address-value.conf` | `Address =` with an empty value (valid for wg-quick) | the same as `no-address.conf` |
| `no-peer.conf` | no `[Peer]` section | as above, with "Needs a server before it can connect" |
| `empty-allowedips.conf` | `AllowedIPs =` with an empty value, the only server | parsed; unfinished like `no-address.conf`: no peer has a range, so it cannot run (a tunnel to finish on the Mac, refused where it must be complete) |
| `peer-routes-nothing.conf` | two servers, the second with `AllowedIPs =` | complete (the first routes) and without an error; the review warns "This peer routes nothing." for the second, and also `missingDNS` because the file has no `DNS` line |
| `stock-client-accepts.conf` | `ListenPort = 0`, an empty `DNS =`, trailing commas, underscores in a search domain and a host name, `[Peer]` before `[Interface]` | accepted without an error, as the stock client does; port 0 is no fixed port |
| `no-private-key.conf` | `[Interface]` without `PrivateKey` | refused (`invalidKey`) |
| `not-a-config.conf` | plain text | refused (`unknownKey`) |
| `mtu-below-1280.conf` | `MTU = 1000` | imported as written with `warning/unusualMTU`: the file is IPv4 only, where WGEX takes 576 and up |

UTF-16 files are built inside the tests from the fixtures above, so no binary fixture is kept.
