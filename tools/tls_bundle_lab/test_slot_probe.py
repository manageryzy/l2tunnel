"""Offline checks of the slot hook, proof conditions and bounded runner."""

import unittest
from types import SimpleNamespace

from tools.tls_bundle_lab import slot_probe as probe


class SlotProof(unittest.TestCase):
    def case(self, lanes=4, slot=0):
        other = (slot + 1) % lanes
        epoch = int(slot != 0)
        before = {i: (int(i != 0), 24000 + i) for i in range(lanes)}

        def snapshots(phase):
            def sample(i):
                generation = before[i][0]
                if i == slot and phase == 2:
                    generation += 4
                if i == other and lanes == 4 and phase:
                    generation += 1
                return [generation, 100 * (phase + 1), 80 * (phase + 1)]

            return [{i: sample(i) for i in range(lanes)} for _ in range(2)]

        options = SimpleNamespace(lanes=lanes, slot=slot, fault_seconds=15)
        event = dict(
            slot=slot,
            epoch=epoch,
            port=before[slot][1],
            dropped=123,
            cleared=17.2,
            replacement=18,
            slots_before=snapshots(0),
            slots_during=snapshots(1),
            slots_after=snapshots(2),
            slot_hold=dict(active_ns=1_000_000_000, release_ns=16_000_000_000),
        )
        life = f"BOND_MAP 0 0 11962 24000\nBOND_DOWN {slot} {epoch} echo_timeout\n"
        hooks = [
            f"LAB_SLOT HELD {slot} {epoch + 1} 2500000000",
            f"LAB_SLOT HELD {slot} {epoch + 2} 2700000000",
        ]
        if lanes == 4:
            port = probe.sibling(event, before, before, {p for _, p in before.values()})
            self.assertEqual(port, before[other][1])
            event["slot_hold"]["reset_ns"] = 8_500_000_000
            life += f"BOND_DOWN {other} {before[other][0]} read_reset\n"
            hooks.append(f"LAB_SLOT DIAL {other} {before[other][0] + 1} 8700000000")
        hooks.extend(
            [
                f"LAB_SLOT HELD {slot} {epoch + 3} 15500000000",
                f"LAB_SLOT DIAL {slot} {epoch + 4} 16700000000",
            ]
        )
        return options, event, [life, life + "\n".join(hooks) + "\n"]

    def test_all_slots_including_primary(self):
        for lanes in (2, 4):
            for slot in range(lanes):
                with self.subTest(lanes=lanes, slot=slot):
                    options, event, logs = self.case(lanes, slot)
                    probe.verify(options, event, logs)
                    hold = event["slot_hold"]
                    self.assertEqual(len(hold["held"]), 3)
                    self.assertEqual(hold["recovered_epoch"], event["epoch"] + 4)
                    self.assertEqual("sibling" in hold, lanes == 4)

    def test_reject_early_missing_wrong_or_unrelated_hooks(self):
        for old, new in (
            ("HELD 0 1", "DIAL 0 1"),
            ("HELD 0 2", "HELD 2 2"),
            ("HELD 0 2", "MISSING"),
            ("HELD 0 3", "HELD 0 7"),
            ("15500000000", "7500000000"),
            ("DIAL 1 2", "HELD 1 2"),
            ("DIAL 1 2", "DIAL 2 2"),
            ("8700000000", "17000000000"),
            ("16700000000", "14000000000"),
            ("DIAL 0 4", "DIAL 0 5"),
            ("BOND_DOWN 1 1", "BOND_DOWN 1 2"),
            ("BOND_DOWN 0 0", "BOND_DOWN 0 1"),
            ("BOND_MAP", "BOND_MAP 0 0 11962 25000\nBOND_MAP"),
            ("BOND_MAP", "LAB_SLOT_ERROR 0 9\nBOND_MAP"),
        ):
            with self.subTest(old=old, new=new):
                o, event, logs = self.case()
                logs[1] = logs[1].replace(old, new)
                with self.assertRaises(ValueError):
                    probe.verify(o, event, logs)

    def test_reject_missing_progress_wrong_generation_and_short_holds(self):
        for update in (
            lambda e: e.update(dropped=0),
            lambda e: e.update(replacement=16.5),
            lambda e: e["slot_hold"].update(release_ns=15_900_000_000),
            lambda e: e["slot_hold"].pop("reset_ns"),
            lambda e: e["slots_during"][0].update({0: [1, 500, 20]}),
            lambda e: e["slots_during"][0].update({1: [2, 0, 20]}),
            lambda e: e["slots_during"][0].update({2: [1, 100, 20]}),
            lambda e: e["slots_after"][0].update({0: [5, 500, 20]}),
            lambda e: e["slots_after"][1].update({3: [2, 500, 20]}),
        ):
            o, event, logs = self.case()
            update(event)
            with self.assertRaises(ValueError):
                probe.verify(o, event, logs)

    def test_reset_never_selects_changed_missing_or_target_port(self):
        _, event, _ = self.case()
        for port, current, sockets in (
            (24001, (1, 24002), {24001, 24002}),
            (24001, (2, 24001), {24001}),
            (24001, (1, 24001), set()),
            (24000, (1, 24000), {24000}),
        ):
            with self.assertRaises(ValueError):
                probe.sibling(event, {1: (1, port)}, {1: current}, sockets)

    def test_challenge_cut_must_match_every_held_generation(self):
        o, event, logs = self.case()
        o.cut_at_challenge = True
        complete = (
            "LAB_CUT 0 1 2600000000\nLAB_CUT 0 2 2800000000\nLAB_CUT 0 3 15600000000\n"
        )
        for invalid in (
            "",
            complete.split("\n", 1)[1],
            complete.replace("0 1 ", "1 1 "),
            complete.replace("2600000000", "2800000000"),
        ):
            with self.assertRaisesRegex(ValueError, "challenge cut"):
                probe.verify(o, event, [logs[0], logs[1] + invalid])
        probe.verify(o, event, [logs[0], logs[1] + complete])
        self.assertEqual(len(event["slot_hold"]["challenge_cuts"]), 3)
        o.cut_at_challenge = False
        with self.assertRaisesRegex(ValueError, "unexpected challenge cut"):
            probe.verify(o, event, [logs[0], logs[1] + complete])

    def test_first_release_then_second_failure_remains_failed(self):
        o, event, logs = self.case()
        for side in event["slots_after"]:
            side[o.slot][0] += 1
        with self.assertRaisesRegex(ValueError, "mapped then was replaced"):
            probe.verify(o, event, [log + "BOND_MAP 0 4 1 2\n" for log in logs])

    def test_first_record_uses_sender_readiness_and_peer_consumption(self):
        event = dict(slot=2, slot_hold=dict(recovered_epoch=7, release_ns=1000))
        server = "LAB_READY 2 7 1200\nLAB_FRESH 2 7 33 1800\nLAB_READ 2 7 33 1900\n"
        client = "LAB_READY 2 7 1400\nLAB_FRESH 2 7 48 1550\nLAB_READ 2 7 48 1700\n"
        probe.rejoin_times(event, [server, client])
        down = event["slot_hold"]["first_record"]["down"]
        self.assertEqual(down["sequence"], 48)
        self.assertEqual(down["ready_consumed_ms"], 0.0005)
        for invalid in [
            client + client,
            client.replace("2 7 48", "2 6 48"),
            client.replace("48 1700", "33 1700"),
            client.replace("1550", "1100"),
            client.replace("1700", "1470"),
        ]:
            with self.assertRaises(ValueError):
                probe.rejoin_times(event, [server, invalid])

    def test_generation_anchors_and_namespace_guards(self):
        source = (probe.ROOT / probe.BUNDLE / "join.rs").read_text()
        hook = probe.join(source)
        self.assertLess(hook.index("generation = next;"), hook.index("LAB_SLOT_ERROR"))
        self.assertLess(
            hook.index("if held {\n"), hook.index("let mut c = dial().await?;")
        )
        source = (probe.ROOT / probe.LAB / "run.py").read_text()
        runner = probe.runner(source)
        compile(runner, "run.py", "exec")
        self.assertNotIn("--tcp-flags SYN SYN", runner)
        self.assertIn('rules = [rule(f"-s {src} -d {dst} {target}")]', runner)
        self.assertIn("os.getpid() == 1", runner)
        self.assertIn("ids[0] != ids[1]", runner)
        self.assertIn("if i == 1 else settings", runner)
        self.assertIn('cmd(pre + ["iptables", "-C", *rules[0]])', runner)
        self.assertIn('cmd(pre + ["iptables", "-D", *r])', runner)
        self.assertIn('results["parent_generations"] != [1, 1]', runner)
        self.assertIn("slot_probe.verify(o, record, proc_logs(d))", runner)
        self.assertIn("require(len(packets) == len(seen) == len(requests)", runner)
        with self.assertRaises(ValueError):
            probe.runner(runner)
        with self.assertRaises(ValueError):
            probe.join("")
