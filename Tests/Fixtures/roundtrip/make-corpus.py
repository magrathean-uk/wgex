#!/usr/bin/env python3
"""Rebuilds the #13 round-trip corpus byte-for-byte. Run: python3 -I make-corpus.py <output-folder>

Every key is synthetic: a SHA-256 of a fixed label, clamped like `wg genkey`, with its real X25519 public key (RFC 7748),
so nothing here is, or was ever, a key in use. Addresses use 10.77.0.0/16 and the documentation ranges only.
Archives are written by hand (stored and raw-deflate entries, no extra fields) so every reader path sees a plain ZIP32.
"""
import hashlib, base64, os, struct, sys, zlib

P = 2**255 - 19


def _x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little"); x1 = u; x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1; swap ^= bit
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % P; aa = a * a % P; b = (x2 - z2) % P; bb = b * b % P; e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P; da = d * a % P; cb = c * b % P
        x3 = (da + cb) ** 2 % P; z3 = x1 * (da - cb) ** 2 % P; x2 = aa * bb % P; z2 = e * (aa + 121665 * e) % P
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def private(label):
    raw = bytearray(hashlib.sha256(("wgex-roundtrip-corpus-" + label).encode()).digest())
    raw[0] &= 248; raw[31] &= 127; raw[31] |= 64
    return bytes(raw)


def b64(raw): return base64.b64encode(raw).decode()
def priv(label): return b64(private(label))
def pub(label): return b64(_x25519(private(label), 9))


def conf(label, address, peers, dns="10.77.0.1", extra="", head="# synthetic fixture: generated keys, not real\n"):
    text = f"{head}[Interface]\nPrivateKey = {priv(label)}\nAddress = {address}\n"
    if dns: text += f"DNS = {dns}\n"
    text += extra
    for i, p in enumerate(peers):
        text += f"\n[Peer]\nPublicKey = {pub('peer-' + p)}\n"
        if i == 0: text += f"PresharedKey = {priv('psk-' + label)}\n"
        text += f"AllowedIPs = 10.78.{i}.0/24\nEndpoint = 192.0.2.{i + 1}:51820\n"
        if i == 0: text += "PersistentKeepalive = 25\n"
    return text


FILES = {
    # Several peers, a WGEX comment, recognised interface settings, non-ASCII comments.
    "conf/wgex-comments-multi-peer.conf": conf(
        "multi", "10.77.1.2/32", ["a", "b", "c", "d"], dns="10.77.1.1, 10.77.1.2",
        extra="ListenPort = 51999\nMTU = 1380\n# WGEX-Exclude = 198.51.100.0/24, example.test, 6881/udp\n",
        head="# 名前 ✓ synthetic fixture, generated keys\n"),
    # Settings WGEX recognises but does not apply, and hook lines that are kept as text and never run.
    "conf/legacy-settings.conf": conf(
        "legacy", "10.77.2.2/32", ["a"], extra="FwMark = 51820\nSaveConfig = true\nTable = off\n"
        "PreUp = sysctl -w net.ipv4.ip_forward=1\nPostUp = echo up\nPostDown = echo down\n"),
    # Two files with one private key (a copy kept under another name) and different peers.
    "conf/same-key-a.conf": conf("shared", "10.77.3.2/32", ["a"]),
    "conf/same-key-b.conf": conf("shared", "10.77.3.3/32", ["b"]),
    # Key-shaped tokens in comments (a retired private key and a public key): kept out of the stored text, so an export of this
    # file is not byte for byte; each token comes back as `$WGEX_REDACTED$`.
    "conf/key-shaped-comment.conf": conf(
        "commented", "10.77.7.2/32", ["a"],
        extra=f"# retired key: {priv('retired')}\n# old server: {pub('peer-old')} # was here\n"),
    # Malformed in three different ways.
    "conf/malformed-bad-key.conf": "[Interface]\nPrivateKey = not a key\nAddress = 10.77.4.2/32\n",
    "conf/malformed-no-peer.conf": f"[Interface]\nPrivateKey = {priv('nopeer')}\n",
    "conf/malformed-binary.conf": "[Interface]\nPrivateKey = \x00\x01\x02\x03\n",
}

ZIPS = {
    # Valid tunnels beside everything a real archive holds that is not one.
    "archives/mixed.zip": [
        ("Home.conf", conf("zip-home", "10.77.5.2/32", ["a", "b"]), 8),
        ("sub/Office.conf", conf("zip-office", "10.77.5.3/32", ["c"]), 0),
        ("home.conf", conf("zip-home2", "10.77.5.4/32", ["d"]), 8),
        ("broken.conf", "[Interface]\nPrivateKey = nope\n", 8),
        ("notes.txt", "not a tunnel\n", 8),
        ("sub/", "", 0),
        ("__MACOSX/sub/._Office.conf", "\x00\x05\x16\x07 finder metadata", 0),
    ],
    # Names at the 128 character bound and one over, counted in characters (each flag is two scalars, eight UTF-8 bytes).
    "archives/long-unicode-names.zip": [
        ("\U0001F1EF\U0001F1F5" * 128 + ".conf", conf("long-exact", "10.77.6.2/32", ["a"]), 8),
        ("\U0001F1EF\U0001F1F5" * 129 + ".conf", conf("long-over", "10.77.6.3/32", ["a"]), 8),
        ("é" * 128 + ".conf", conf("long-accent", "10.77.6.4/32", ["a"]), 0),
    ],
}


def zip_bytes(entries):
    out = b""; central = b""
    for name, text, method in entries:
        n = name.encode(); data = text.encode("latin-1" if "\x00" in text else "utf-8")
        comp = data
        if method == 8:
            c = zlib.compressobj(6, zlib.DEFLATED, -15); comp = c.compress(data) + c.flush()
        crc = zlib.crc32(data) & 0xFFFFFFFF; offset = len(out); flags = 0x800
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method, 0, 0, crc, len(comp), len(data), len(n), 0) + n + comp
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0, 20, flags, method, 0, 0, crc, len(comp), len(data), len(n),
                               0, 0, 0, 0, 0, offset) + n
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(central), len(out), 0)
    return out + central + end


if __name__ == "__main__":
    root = sys.argv[1]
    for rel, text in FILES.items():
        path = os.path.join(root, rel); os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").write(text.encode("latin-1" if "\x00" in text else "utf-8"))
    for rel, entries in ZIPS.items():
        path = os.path.join(root, rel); os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").write(zip_bytes(entries))
