"""Offline checks for the bounded Linux path size diagnostic."""
from contextlib import redirect_stderr
from io import StringIO
import errno
import os
import socket
import sys
import time
import unittest
from unittest.mock import Mock, patch

from tools import path_size_probe as probe


KEY = os.urandom(32)
PEER = ("192.0.2.1", 6789)


def request(index):
    return probe.signed(KEY, probe.REQUEST, bytes([index]) + bytes(
        probe.SCHEDULE[index] - probe.UDP_HEADERS - probe.TAG - 1))


class PathSizeTest(unittest.TestCase):
    def test_sizes_and_direction_authentication(self):
        for i, size in enumerate(probe.SCHEDULE):
            packet = request(i)
            self.assertEqual(len(packet), size - 28)
            self.assertTrue(probe.valid(KEY, probe.REQUEST, packet))
            self.assertFalse(probe.valid(KEY, probe.REPLY, packet))
            self.assertFalse(probe.valid(os.urandom(32), probe.REQUEST, packet))
        for bad in (b"", b"\xff", packet[:-1], packet + b"!", packet[:1] + b"x" + packet[2:],
                    probe.signed(KEY, probe.REQUEST, b"\x00" + packet[1:-probe.TAG])):
            self.assertFalse(probe.valid(KEY, probe.REQUEST, bad))

    def test_server_pins_only_after_authentication_and_rejects_replays(self):
        sock = Mock()
        a, b = request(0), request(1)
        other_port = (PEER[0], PEER[1] + 1)
        inputs = [(a, ("192.0.2.2", 1234)), (a[:-1], other_port), (a, PEER),
                  (a, PEER), (b, other_port), (b, PEER)]
        sock.recvfrom.side_effect = inputs
        sock.sendto.side_effect = [len(a), OSError(errno.EMSGSIZE, "too large")]
        with patch.object(probe.time, "monotonic", side_effect=[0] * (len(inputs) + 1) + [10]):
            result = probe.serve(sock, KEY, PEER[0], 9)
        self.assertEqual(result, {"received": [0, 1], "replied": [0], "emsgsize": [1]})
        self.assertEqual(sock.sendto.call_count, 2)
        for call, original in zip(sock.sendto.call_args_list, (a, b), strict=True):
            reply, target = call.args
            self.assertEqual(target, PEER)
            self.assertEqual(reply[:-probe.TAG], original[:-probe.TAG])
            self.assertTrue(probe.valid(KEY, probe.REPLY, reply))

    def test_failed_send_does_not_become_a_measurement(self):
        sock = Mock()
        sock.sendto.side_effect = OSError(errno.ENETUNREACH, "unreachable")
        with self.assertRaises(OSError):
            probe.send(sock, request(0), PEER, set())
        sock.recvfrom.side_effect = TimeoutError
        self.assertEqual(probe.receive(sock, 0.2), (b"", None))
        sock.settimeout.assert_called_once_with(0.2)
        self.assertEqual(probe.serve(sock, KEY, PEER[0], time.monotonic() - 1)["received"], [])

    def test_candidate_requires_distinct_echoes_and_respects_current_route(self):
        all_ids = set(range(len(probe.SCHEDULE)))

        def pick(hits, mtu=1500):
            return probe.summarize(all_ids, hits, set(), 1500, mtu)["candidate_tcp_mss"]

        self.assertIsNone(pick(set()))
        self.assertIsNone(pick(set(range(len(probe.SIZES)))))
        self.assertEqual(pick(all_ids), 1460)
        self.assertEqual(pick(all_ids, 1476), 1436)
        self.assertIsNone(pick(all_ids, 1199))
        self.assertEqual(pick({i for i in all_ids if probe.SCHEDULE[i] <= 1400}), 1360)

    def test_client_ignores_returns_not_bound_to_the_sent_request(self):
        class Link:
            def __init__(self):
                self.now = 0
                self.pending = []
                self.sends = 0

            def connect(self, peer):
                self.peer = peer

            def getsockopt(self, *args):
                return 1500

            def settimeout(self, timeout):
                self.timeout = timeout

            def sendto(self, packet, peer):
                self.sends += 1
                body = packet[:-probe.TAG]
                reply = probe.signed(KEY, probe.REPLY, body)
                if len(packet) + probe.UDP_HEADERS == 1476:
                    # The same valid return counted more than once would bias selection.
                    if packet[0] < len(probe.SIZES):
                        self.pending.extend([(reply, peer), (reply, peer)])
                elif len(packet) + probe.UDP_HEADERS == 1400:
                    self.pending.append((reply, peer))
                else:
                    changed = body[:-1] + bytes([body[-1] ^ 1])
                    self.pending.extend([(reply, ("192.0.2.9", 1234)), (packet, peer),
                                         (probe.signed(KEY, probe.REPLY, changed), peer)])
                return len(packet)

            def recvfrom(self, length):
                if self.pending:
                    return self.pending.pop(0)
                self.now += self.timeout
                raise TimeoutError

        link = Link()
        with patch.object(probe.time, "monotonic", side_effect=lambda: link.now):
            result = probe.measure(link, KEY, PEER)
        self.assertEqual(link.sends, len(probe.SCHEDULE))
        self.assertEqual(result["candidate_tcp_mss"], 1360)
        self.assertEqual(len(result["echoed"]), probe.ROUNDS + 1)

    def test_client_records_delayed_mtu_events_without_rejecting_the_next_send(self):
        sock = Mock()
        sock.getsockopt.side_effect = [1500, 1476]
        sock.sendto.side_effect = lambda data, peer: len(data)
        times = [0, 0, 0.01, 0.02, 0.2, 60]
        with patch.object(probe, "SCHEDULE", (1200, 1200)), \
                patch.object(probe, "receive", side_effect=[OSError(errno.EMSGSIZE, "too big"), (b"", None)]), \
                patch.object(probe.time, "monotonic", side_effect=times):
            result = probe.measure(sock, KEY, PEER)
        self.assertEqual(result["receive_emsgsize"], 1)
        self.assertEqual(result["emsgsize"], [])
        self.assertEqual(result["sent"], [0, 1])
        self.assertEqual(result["route_mtu_after"], 1476)
        self.assertIsNone(result["candidate_tcp_mss"])

    def test_unrelated_client_receive_errors_are_fatal(self):
        sock = Mock()
        sock.recvfrom.side_effect = ConnectionRefusedError
        sock.sendto.side_effect = lambda data, peer: len(data)
        with self.assertRaises(ConnectionRefusedError):
            probe.measure(sock, KEY, PEER)

    def test_incomplete_schedule_has_no_result(self):
        with patch.object(probe.time, "monotonic", side_effect=[0, 60]), self.assertRaises(TimeoutError):
            probe.measure(Mock(), KEY, PEER)

    def test_no_measurement_without_valid_input(self):
        for address in ("0.0.0.0", "::1", "255.255.255.255", "224.0.0.1", "example.org"):
            with self.assertRaises(ValueError):
                probe.address(address)
        for port, key in (("80", KEY.hex()), ("70000", KEY.hex()), ("6789", "bad"),
                          ("6789", KEY.hex() + "ff")):
            argv = ["probe", "measure", "--bind", "127.0.0.1", "--peer", PEER[0], "--port", port]
            with patch.object(sys, "argv", argv), patch.object(sys, "stdin", StringIO(key)), \
                    patch.object(socket, "socket") as create, redirect_stderr(StringIO()), \
                    self.assertRaises(SystemExit):
                probe.main()
            create.assert_not_called()
