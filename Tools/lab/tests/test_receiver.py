# SPDX-License-Identifier: MIT
"""Receiver protocol and lifetime coverage, without opening network sockets."""
import importlib.util
from pathlib import Path
import unittest
import time
from unittest.mock import Mock, MagicMock

SPEC = importlib.util.spec_from_file_location("receiver", Path(__file__).resolve().parents[2] / "leakprobe/receiver.py")
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


class ReceiverTests(unittest.TestCase):
    def poll_stream(self, *chunks):
        """One accepted TCP client whose reads return the chunks in turn; returns (receiver, client)."""
        receiver = R.Receiver.__new__(R.Receiver)
        receiver.scope, receiver.controls, receiver.observations = "outside_tunnel", set(), []
        receiver.last_poll, receiver.healthy = time.monotonic(), True
        client = MagicMock()
        client.__enter__.return_value = client
        client.recv.side_effect = list(chunks)
        client.sendall.side_effect = BrokenPipeError()
        listener = Mock()
        listener.accept.return_value = (client, None)
        key = Mock(fileobj=listener, data=("192.168.64.1", 8088, "http"))
        receiver.selector = Mock()
        receiver.selector.select.return_value = [(key, 1)]
        receiver.poll()
        return receiver, client

    def test_a_received_tcp_marker_survives_a_closed_client_response(self):
        receiver, _ = self.poll_stream(b"WGEXLEAK fixture-received", b"")
        self.assertEqual(receiver.observations[0]["proto"], "tcp")

    def test_a_split_marker_is_recorded_once_and_whole(self):
        for proto, chunks in [("tcp", (b"WGEXLEAK lab", b"-fixture", b"")),
                              ("http", (b"GE", b"T /marker/lab", b"-fixture HTTP/1.1\r\n", b"Host: lab\r\n\r\n")),
                              ("http", (b"GET /marker/lab-fixture HTTP/1.1\r\n", TimeoutError()))]:
            with self.subTest(chunks=chunks):
                receiver, client = self.poll_stream(*chunks)
                self.assertEqual([(item["nonce"], item["proto"]) for item in receiver.observations], [("lab-fixture", proto)])
                client.sendall.assert_called_once()

    def test_an_unfinished_marker_records_no_prefix(self):
        for chunks in [(b"WGEXLEAK lab", TimeoutError()), (b"WGEXLEAK lab", ConnectionResetError()),
                       (b"GET /marker/lab", b""), (b"GET /marker/lab", TimeoutError())]:
            with self.subTest(chunks=chunks):
                receiver, _ = self.poll_stream(*chunks)
                self.assertEqual(receiver.observations, [])

    def test_another_protocols_marker_on_the_dns_port_is_ignored(self):
        receiver = R.Receiver.__new__(R.Receiver)
        receiver.scope, receiver.controls, receiver.observations = "outside_tunnel", set(), []
        receiver.last_poll, receiver.healthy = time.monotonic(), True
        sock = Mock()
        source = ("192.0.2.9", 40000)
        sock.recvfrom.side_effect = [(b"WGEXLEAK fixture", source), (R.payload("dns", "fixture-question"), source)]
        key = Mock(fileobj=sock, data=("192.0.2.1", 5353, "dns"))
        receiver.selector = Mock()
        receiver.selector.select.return_value = [(key, 1)]
        receiver.poll()
        sock.sendto.assert_not_called()
        self.assertEqual(receiver.observations, [])
        receiver.poll()
        sock.sendto.assert_called_once()
        self.assertEqual([item["nonce"] for item in receiver.observations], ["fixture-question"])

    def test_system_resolver_edns_query_gets_a_well_formed_answer(self):
        query = bytearray(R.payload("dns", "fixture-system"))
        query[10:12] = b"\0\1"
        query += b"\0\0\x29\x04\xd0\0\0\0\0\0\0"
        self.assertEqual(R.marker(bytes(query)), ("fixture-system", "dns"))
        response = R.dns_reply(bytes(query), "10.77.0.1")
        self.assertEqual(response[6:8], b"\0\1")
        self.assertEqual(response[10:12], b"\0\0")
        self.assertEqual(response[-4:], bytes([10, 77, 0, 1]))
        self.assertIsNone(R.marker(bytes(query) + b"\0"))

    def test_wire_formats_match_guest_generator(self):
        for proto in ["dns", "http", "udp", "tcp"]:
            expected = "udp" if proto == "tcp" else proto
            self.assertEqual(R.marker(R.payload(proto, "lab-fixture")), ("lab-fixture", expected))
        self.assertIsNone(R.marker(b"GET /marker/bad?nonce HTTP/1.1\r\n\r\n"))
        self.assertIsNone(R.marker(b"WGEXLEAK INVALID"))
        self.assertIsNone(R.marker(R.payload("dns", "fixture")[:-1]))

    def test_coverage_reports_health_and_tcp_http_binding_separately(self):
        receiver = R.Receiver.__new__(R.Receiver)
        receiver.bindings = [(None, "192.168.64.1", 8088, "http")]
        receiver.scope, receiver.digest = "outside_tunnel", "digest"
        receiver.start, receiver.healthy = 1, False
        receiver.config, receiver.observations = {}, []
        record = receiver.record(9)
        self.assertEqual({item["proto"] for item in record["receiverCoverage"]}, {"http", "tcp"})
        self.assertTrue(all(not item["healthy"] for item in record["receiverCoverage"]))
        self.assertEqual(record["receiverCoverage"][0]["end"], 9)
