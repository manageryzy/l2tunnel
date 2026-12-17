import json
import unittest
from unittest.mock import patch

from tools import hub_wan_setup as setup


def lane(index, **overrides):
    row = dict(peer_id=123456, generation=56789, lane_id=index,
               lane_role="paired-" + setup.ROLES[index], remote_addr="private")
    return {**row, **overrides}


def reply(*rows):
    return dict(ok=True, active_sessions=list(rows))


class SetupTraceTest(unittest.TestCase):
    def test_peer_and_role_checks(self):
        self.assertEqual(setup._sessions(reply()), {})
        self.assertEqual(setup._sessions(reply(lane(1), lane(0))), {0: (123456, 56789), 1: (123456, 56789)})
        for malformed in [None, {}, {"ok": 1, "active_sessions": []}, reply(None),
                          reply(lane(0), lane(1, peer_id=2)), reply(lane(0), lane(0)),
                          reply(lane(1, lane_role="paired-uplink")),
                          reply(lane(1), lane(0), lane(1))]:
            with self.assertRaises(ValueError):
                setup._sessions(malformed)

    def test_session_identity_bounds_match_daemon(self):
        peer, generation = 2**32 - 1, 2**64 - 1
        self.assertEqual(setup._sessions(reply(lane(0, peer_id=peer, generation=generation))),
                         {0: (peer, generation)})
        for field, limit in (("peer_id", 2**32), ("generation", 2**64), ("lane_id", 2)):
            for value in (-1, False, 0.0, limit):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    setup._sessions(reply(lane(0, **{field: value})))

    def test_timeout_retains_transitions_without_identifiers(self):
        up = setup._sessions(reply(lane(0)))
        both = setup._sessions(reply(lane(0), lane(1)))
        with patch.object(setup.time, "monotonic", return_value=0.0) as now, patch.object(
                setup, "_read", side_effect=[{}, up, up, both, TimeoutError("private")]):
            trace = setup.LaneTrace()
            for n in range(4):
                now.return_value = n
                self.assertTrue(trace.poll("private", 15))
            now.return_value = 14
            self.assertFalse(trace.poll("private", 15))
            now.return_value = 15
            data = trace.summary()
        self.assertEqual([t["roles"] for t in data["transitions"]], [[], ["uplink"], ["downlink", "uplink"]])
        self.assertEqual(data["samples"], 4)
        self.assertEqual(data["poll_errors"], 1)
        self.assertEqual(data["last_sample_ms"], 3000)
        self.assertEqual(data["max_poll_gap_ms"], 12000)
        for value in ("123456", "56789", "private"):
            self.assertNotIn(value, json.dumps(data))

    def test_no_snapshot_is_unknown_and_late_read_is_ignored(self):
        with patch.object(setup.time, "monotonic", side_effect=[0, 0, .051, .06]), patch.object(
                setup, "_read", return_value={}):
            trace = setup.LaneTrace()
            self.assertFalse(trace.poll("unused", .04))
            data = trace.summary()
        self.assertIsNone(data["max_active_lanes"])
        self.assertIsNone(data["last_sample_ms"])
        self.assertEqual(data["transitions"], [])

    def test_replacement_and_teardown_remain_visible_at_limit(self):
        changes = [{0: (3, i)} for i in range(100)] + [{}]
        with patch.object(setup, "_read", side_effect=changes), patch.object(setup.time, "monotonic", return_value=1):
            trace = setup.LaneTrace()
            for _ in changes:
                self.assertTrue(trace.poll("unused", 2))
            result = trace.summary()
        self.assertEqual(result["max_active_lanes"], 1)
        self.assertEqual(len(result["transitions"]), setup.MAX_TRANSITIONS)
        self.assertEqual(result["skipped_transitions"], len(changes) - setup.MAX_TRANSITIONS)
        self.assertTrue(result["transitions"][1]["replaced"])
        self.assertEqual(result["transitions"][-1]["roles"], [])

    def test_split_reply_and_absolute_timeout(self):
        with patch.object(setup.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.side_effect = [b'{"ok":true,', b'"active_sessions":[]}\n']
            self.assertEqual(setup._read("unused", setup.time.monotonic() + 2), {})
            sock.recv.side_effect = [b"{", b"more"]
            with patch.object(setup.time, "monotonic", side_effect=[0, 0, .01, .051]):
                with self.assertRaises(TimeoutError):
                    setup._read("unused", .05)
            self.assertEqual(sock.recv.call_count, 3)

    def test_unterminated_and_oversized(self):
        for chunks in ([b"{}", b""], [b"x" * 4096] * (setup.MAX_REPLY // 4096)):
            with patch.object(setup.socket, "socket") as factory:
                factory.return_value.__enter__.return_value.recv.side_effect = chunks
                with self.assertRaises(ValueError):
                    setup._read("unused", setup.time.monotonic() + 2)
