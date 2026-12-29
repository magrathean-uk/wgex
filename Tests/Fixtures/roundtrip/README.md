# Round-trip corpus (#13)

**Synthetic.** Every key is a SHA-256 of a fixed label, clamped like `wg genkey`, with its real X25519 public key. None of it is
or was a key in use. Addresses are `10.77.0.0/16` and documentation ranges. Rebuild `conf/` and `archives/` byte for byte with
`python3 -I make-corpus.py <folder>`.

| Path | Purpose |
|---|---|
| `conf/wgex-comments-multi-peer.conf` | four peers, PSK, keepalive, `MTU`, `ListenPort`, `# WGEX-Exclude`, non-ASCII comment |
| `conf/legacy-settings.conf` | `FwMark`, `SaveConfig`, `Table = off`, three hook lines |
| `conf/key-shaped-comment.conf` | a retired private key and a public key in comments: never stored, exported as `$WGEX_REDACTED$` |
| `conf/same-key-{a,b}.conf` | one private key, two files, different peers |
| `conf/malformed-{bad-key,binary}.conf` | two different ways to be refused |
| `conf/malformed-no-peer.conf` | no peer: offered and saved as an unfinished tunnel, which cannot connect yet |
| `archives/mixed.zip` | tunnels in a folder, a case-only twin, a broken tunnel, `notes.txt`, a directory entry, Finder metadata |
| `archives/long-unicode-names.zip` | names of 128 and 129 characters (1,024 and 1,032 bytes) and 128 accented ones |
| `older-documents/v{1,2,3}-tunnel.json` | stored profile documents of schema 1, 2 and 3, frozen by hand from the encoder of that time; not regenerated |

The older documents are hand-kept on purpose: the store tests that derive old documents from today's encoder cannot notice a
renamed field, a file can. Never edit them to make a test pass.
