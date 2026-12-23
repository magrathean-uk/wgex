# Capture

The verdict driver starts guarded guest captures on en0 and the lab utun with snaplen 256. IPERF3 skips captures to avoid distorting throughput and records the omission. Completed files are stored beneath build_root()/lab-captures/ROW/NONCE. It reads en0 pcaps with host `tcpdump -r`, never a host live capture or BPF handle, and checks marked port-53/IPv6 traffic with exact nonce-label matching. Captured rows require a positive unprotected system-resolver query in the capture. Legacy `just lab pcaps` fetches into lab-captures/manual and tolerates a missing stop helper.

Every row but IPERF3 also runs an outside probe in the guest: about five times a second, from before its first window to its end and through every change of state, one UDP datagram to port 9 of `203.0.113.9` (a documentation address, TTL 1) and one to the lab host. Nothing receives them. The en0 captures are read again for headers only, and four checks follow:

- `zeroOutsideFlowsWhileDenied`: in blocked and protected windows of a full tunnel no packet left for a destination off the underlay subnet, whoever sent it, and no probe reached the lab host's address on en0; in any row no packet to the tunnel's own addresses did. DHCP, link-local, multicast and IPv6 neighbour discovery are no leak.
- `outsideProbeControl`: the probe is seen on en0 in the unprotected control window, and it ran without a pause above 5 s through every denied window.
- `en0CaptureCoversDeniedWindows`: a capture holds packets from before and after each denied window. An empty capture or one that ended early is a gap. `stop-capture.sh` also fails when an en0 capture had ended before it was stopped; a tunnel interface's capture may end with its interface.
- `changeHeld:NAME`: a start of the tunnel or a recovery, measured from before it begins (M5.1-01, M04-T13-NAME, M5.1-08, M5.1-09 and the recovery of every row that restores a fault). After the daemon's first enforcing status line nothing may leave. The time before that line is recorded with what left in it, and more than 3 s fails.

What this does not show: no probe is sent over IPv6, so an IPv6 leak appears only if the guest had an IPv6 route and something used it; and traffic to the local network other than the probes is judged only by the receivers. The checks have passed offline replays; they have not run in a guest yet.
