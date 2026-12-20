#!/usr/bin/env python3
"""Rebuilds wireguard-export.zip byte-for-byte. Run: python3 -I make-fixture.py <output.zip>

Mimics what wireguard-apple's ZipExporter writes through its bundled minizip (Sources/WireGuardApp/ZipArchive):
one flat "<tunnel name>.conf" entry per tunnel, raw deflate (method 8, default level), general-purpose flags 0
(file names are NOT flagged UTF-8), version-made-by 0, DOS date and time 0, no extra fields, no comment, no directory
entries, no manifest. Contents follow TunnelConfiguration.asWgQuickConfig(): Interface keys in the order PrivateKey,
ListenPort, Address, DNS, MTU; Peer keys PublicKey, PresharedKey, AllowedIPs, Endpoint, PersistentKeepalive; LF endings;
no comments. Keys are the committed test keys (Tests/Fixtures/keys), not real keys.
"""
import struct, sys, zlib

TUNNELS = [  # in TunnelsManager.tunnelNameIsLessThan order (case-insensitive, numeric)
    ("home-full", "[Interface]\nPrivateKey = WDdj0SOuo4z4QVA4Zn2O4yUay9dnTs0IfQ21MYf8UHM=\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n\n"
     "[Peer]\nPublicKey = COBsfbd4CNbiGr1GSspjxAjNwgwECUyLaLRLaAw+OCE=\nPresharedKey = nWZhyxXf/Rrf5pFJAMJCDumgavR2Xx8Rm2dN266VKr4=\n"
     "AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 25\n"),
    ("office split 2", "[Interface]\nPrivateKey = UDw4N5vLR+IxS4Jia1BlhUVXwLb8FTFq7T5E6et+/XQ=\nListenPort = 51821\nAddress = 10.77.0.3/32, fd77:77::3/128\n"
     "DNS = 10.77.0.1, fd77:77::1, corp.example.test\nMTU = 1380\n\n"
     "[Peer]\nPublicKey = COBsfbd4CNbiGr1GSspjxAjNwgwECUyLaLRLaAw+OCE=\nAllowedIPs = 10.77.0.0/16, fd77:77::/32\n"
     "Endpoint = [2001:db8::1]:51820\nPersistentKeepalive = 25\n"),
    ("office split 10", "[Interface]\nPrivateKey = UDw4N5vLR+IxS4Jia1BlhUVXwLb8FTFq7T5E6et+/XQ=\nAddress = 10.77.0.4/32\n\n"
     "[Peer]\nPublicKey = COBsfbd4CNbiGr1GSspjxAjNwgwECUyLaLRLaAw+OCE=\nAllowedIPs = 10.77.1.0/24\nEndpoint = vpn.example.test:51820\n"),
]

def build():
    out = b""; central = b""
    for name, text in TUNNELS:
        n = (name + ".conf").encode(); data = text.encode()
        c = zlib.compressobj(6, zlib.DEFLATED, -15); comp = c.compress(data) + c.flush()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        offset = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, len(comp), len(data), len(n), 0) + n + comp
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0, 20, 0, 8, 0, 0, crc, len(comp), len(data), len(n), 0, 0, 0, 0, 0, offset) + n
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(TUNNELS), len(TUNNELS), len(central), len(out), 0)
    return out + central + end

if __name__ == "__main__":
    open(sys.argv[1], "wb").write(build())
