# Recorded pairing v1 sessions

Version 1 of the WGEX LAN pairing protocol was removed when version 2 (X-Wing HPKE) became the only version. These files keep two real v1 sessions so tests and the fuzz campaign can prove a v1 peer has no route into a v2 actor.

- `manual-from-sender.bin`, `manual-from-tv.bin`: one completed manual-mode session, the exact byte stream each side wrote (4-byte big-endian frame length, then the frame body).
- `qr-from-sender.bin`, `qr-from-tv.bin`: one completed QR-mode session in the same layout.
- `qr-invitation.txt`: the v1 QR text of the QR-mode session.

The sessions were recorded on 5 December 2026 from the v1 actors with the `ipv6-dual-stack.conf` fixture. Every key was ephemeral and discarded; the sealed profile is the public fixture under an unrecoverable HPKE context.
