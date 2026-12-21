"""Synthetic CLI and per-parent budget receipts. No daemon or network I/O."""

import contextlib
import io
import json
import unittest
from unittest.mock import patch

from tools.tls_bundle_lab import budget, run


RATE = 1_000_000
UPPER = 10_000_000_000
PARENT = "BOND_MAP 0 0 11962 32768\n"


def options(extra="", mode="hub", lanes=2, direction="down"):
    base = f"run.py --mode {mode} --bin target/release --lanes {lanes} --direction {direction}"
    with patch("sys.argv", [*base.split(), *extra.split()]):
        return run.options()


def sample(elapsed=250000, *, bps=RATE, **changes):
    fields = dict.fromkeys(budget.FIELDS, 0)
    fields.update(
        bps=bps, burst=budget.expected_burst(bps), elapsed_us=elapsed, peak=64
    )
    fields.update(changes)
    if "paid" not in changes:
        fields["paid"] = sum(fields[k] for k in ("data", "repair", "control", "pulse"))
    return list(fields.values())


def small(elapsed=250000, **changes):
    """Use an artificial burst for generic mathematical boundary tests."""
    return sample(elapsed, burst=64, **changes)


def log(*samples):
    return PARENT + "".join(
        "BOND_BUDGET " + " ".join(map(str, s)) + "\n" for s in samples
    )


class BudgetTests(unittest.TestCase):
    def test_disabled_leaves_legacy_outputs_and_environments_intact(self):
        settings = {"OTHER": "1"}
        for lanes in (1, 2, 4):
            o = options(lanes=lanes)
            self.assertNotIn("bundle_tx_bps", vars(o))
            self.assertNotIn("bundle_reverse_bps", vars(o))
            self.assertIs(settings, budget.environment(o, 0, settings))

    def test_rejects_one_lane_and_invalid_budgets(self):
        for lanes, flags in (
            (1, "--bundle-tx-bps 1000000"),
            (2, "--bundle-reverse-bps 1000000"),
            (2, "--bundle-tx-bps 999999"),
            (4, "--bundle-tx-bps 10000000001"),
            (2, "--bundle-tx-bps 1000000 --bundle-reverse-bps 0"),
            (2, "--bundle-tx-bps 1000000 --bundle-reverse-bps 10000000001"),
            (4, "--bundle-tx-bps 1234567.5"),
        ):
            with (
                self.subTest(lanes=lanes, flags=flags),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                options(flags, lanes=lanes)

    def test_sender_directions_and_independent_readback(self):
        settings = dict(LAB_BOND_METRICS="1")
        for mode in ("common", "hub"):
            for lanes in (2, 4):
                for direction, rates in (
                    ("down", [RATE, UPPER]),
                    ("up", [UPPER, RATE]),
                ):
                    with self.subTest(mode=mode, lanes=lanes, direction=direction):
                        o = options(
                            f"--file-bundle --bundle-tx-bps {RATE} --bundle-reverse-bps {UPPER}",
                            mode,
                            lanes,
                            direction,
                        )
                        self.assertFalse(o.trace_records)
                        self.assertEqual(o.rate, 0)
                        first = budget.environment(o, 0, settings)
                        second = budget.environment(o, 1, first)
                        self.assertEqual(first["LAB_BUNDLE_TX_BPS"], str(rates[0]))
                        self.assertEqual(second["LAB_BUNDLE_TX_BPS"], str(rates[1]))
                        self.assertNotIn("LAB_BUNDLE_TX_BPS", settings)
                        logs = [log(sample(bps=rate)) for rate in rates]
                        report = json.loads(json.dumps(budget.collect(o, logs, True)))
                        self.assertEqual(report["status"], "verified")
                        self.assertEqual(
                            report["sender"],
                            "client" if direction == "up" else "server",
                        )
                        for node, rate in zip(("server", "client"), rates, strict=True):
                            self.assertEqual(report[node]["expected_bps"], rate)
                            self.assertEqual(report[node]["effective_bps"], rate)
                            self.assertEqual(
                                report[node]["samples"], [sample(bps=rate)]
                            )
                        self.assertEqual(
                            budget.collect(o, logs[::-1], True)["status"], "failed"
                        )

    def test_default_reverse_and_complete_samples(self):
        o = options(f"--bundle-tx-bps {RATE}")
        self.assertEqual(o.bundle_reverse_bps, RATE)
        snapshots = [
            sample(data=12, repair=9, pulse=4, control=13, uncertain=5, pending=33),
            sample(
                500000,
                data=15,
                repair=10,
                pulse=8,
                control=14,
                uncertain=6,
                pending=2,
                throttled=12000,
                released=500000,
            ),
        ]
        text = log(*snapshots) + "BOND_MAP 1 9 11962 42424\n"
        result = budget.collect(o, [text, text], True)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["server"]["samples"], snapshots)
        self.assertEqual(result["client"]["samples"], snapshots)
        self.assertEqual(
            result["fields"],
            "bps burst elapsed_us pending paid uncertain data repair control pulse throttled released peak".split(),
        )

    def test_truncated_clock_and_end_pending_for_each_window(self):
        # At 1 Mbps, 8 elapsed microseconds plus the rounding allowance
        # permits ceil(9 / 8) == 2 bytes beyond the original 64-byte burst.
        for start in (0, 250000):
            prefix = [small(start, pending=64)] if start else []
            exact = small(start + 8, uncertain=4, data=60, pending=2)
            budget.validate_samples([*prefix, exact], RATE)
            reason = "interval" if prefix else "cumulative"
            for changes in (
                dict(uncertain=4, data=60, pending=3),
                dict(uncertain=7, data=60),
                dict(data=67, released=12345),
            ):
                with (
                    self.subTest(start=start, changes=changes),
                    self.assertRaisesRegex(ValueError, reason),
                ):
                    budget.validate_samples(
                        [*prefix, small(start + 8, **changes)], RATE
                    )

    def test_every_interval_after_idle_has_only_one_burst(self):
        # Time zero and each consecutive pair individually pass. The last
        # half-second permits 77,926 + ceil(500,001 / 8) = 140,427 bytes.
        first = sample(2_000_000)
        middle = sample(2_250_000, data=100_000)
        end = sample(2_500_000, data=200_000)
        budget.validate_samples([first, middle], RATE)
        budget.validate_samples([middle, end], RATE)
        with self.assertRaisesRegex(ValueError, "interval"):
            budget.validate_samples([first, middle, end], RATE)
        # Include uncertain payments and a fresh pending reservation. A
        # pending amount at interval start must not mint extra headroom.
        start = sample(2_000_000, pending=64)
        for pending in (27, 28):
            end = sample(2_500_000, data=140_000, uncertain=400, pending=pending)
            if pending == 27:
                budget.validate_samples([start, middle, end], RATE)
            else:
                with self.assertRaisesRegex(ValueError, "interval"):
                    budget.validate_samples([start, middle, end], RATE)

    def test_reported_burst_must_match_runtime_formula(self):
        for rate, burst in (
            (RATE, 77_926),
            (65_639_999, 77_926),
            (65_640_000, 77_928),
            (UPPER, 10_012_288),
        ):
            o = options(f"--bundle-tx-bps {rate}")
            self.assertEqual(budget.expected_burst(rate), burst)
            good = log(sample(bps=rate, burst=burst))
            self.assertEqual(
                budget.collect(o, [good, good], True)["status"], "verified"
            )
            for wrong in (burst - 1, burst + 1, 2 * burst):
                bad = log(sample(bps=rate, burst=wrong))
                result = budget.collect(o, [bad, good], True)
                self.assertEqual(result["errors"], ["server: unexpected bundle burst"])

    def test_missing_ticks_and_truncated_coverage(self):
        o = options(f"--bundle-tx-bps {RATE} --scenario clean --duration 1")
        snapshots = [sample(t) for t in (251000, 503000, 756000, 1008000)]
        good = log(*snapshots)
        self.assertEqual(budget.collect(o, [good, good], True)["status"], "verified")
        for incomplete in (
            log(*snapshots[1:]),
            log(snapshots[0], *snapshots[2:]),
            log(snapshots[0]),
            good + "BOND_COPIES 0 1 2 3 4 5 6 7\n",
        ):
            self.assertEqual(
                budget.collect(o, [good, incomplete], True)["status"], "failed"
            )
        fault = options(f"--bundle-tx-bps {RATE} --scenario blocked --fault-seconds 3")
        short = log(*(sample(i * 252000) for i in range(1, 12)))
        self.assertIn(
            "server: truncated budget coverage",
            budget.collect(fault, [short, short], True)["errors"],
        )

    def test_counters_bounds_and_categories(self):
        first = sample(
            pending=5,
            uncertain=8,
            throttled=9,
            released=10,
            data=11,
            repair=7,
            control=4,
            pulse=3,
        )
        for key in (
            "burst",
            "bps",
            "elapsed_us",
            "peak",
            "uncertain",
            "throttled",
            "released",
            "data",
            "repair",
            "control",
            "pulse",
        ):
            values = dict(zip(budget.FIELDS, first, strict=True))
            values["elapsed_us"] = 500000 if key != "elapsed_us" else 250000
            values[key] -= 1
            if key in ("data", "repair", "control", "pulse"):
                values["paid"] -= 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                budget.validate_samples([first, list(values.values())], RATE)
        for bad in (
            sample(pending=65),
            sample(pending=8, peak=7),
            sample(burst=0, peak=0),
            small(peak=65),
            sample(data=6, paid=7),
            sample(repair=1, paid=0),
            sample(uncertain=-1),
            sample(throttled=1 << 64),
            sample(released=False),
        ):
            with self.subTest(sample=bad), self.assertRaises(ValueError):
                budget.validate_samples([bad], RATE)

    def test_missing_malformed_and_replaced_parents_are_not_valid(self):
        o = options(f"--bundle-tx-bps {RATE}")
        good = log(sample())
        for bad in (
            "",
            PARENT,
            good.replace(PARENT, ""),
            good + good,
            good.rstrip(),
            good.replace("BOND_BUDGET ", "BOND_BUDGET 1 "),
            good.replace("BOND_BUDGET ", "BOND_BUDGET -"),
            good.replace("BOND_BUDGET ", "BOND_BUDGET x"),
            log(sample(uncertain=1 << 64)),
            log(sample(), sample(500000, bps=RATE + 1)),
        ):
            with self.subTest(bad=bad):
                result = budget.collect(o, [bad, good], True)
                self.assertEqual(result["status"], "failed")
                self.assertTrue(result["errors"])
                self.assertEqual(result["client"]["samples"], [sample()])
        replaced = budget.collect(o, [good + good, good], True)
        self.assertEqual(replaced["errors"], ["server: ambiguous parent count"])
        self.assertEqual(replaced["server"]["parents"], 2)
        missing = budget.collect(o, ["", ""], False)
        self.assertEqual(missing["status"], "setup_failed")
        self.assertEqual(missing["errors"], [])
        self.assertIsNone(missing["server"]["effective_bps"])


class TrafficTests(unittest.TestCase):
    def test_insufficient_sample_coverage_cannot_verify_goodput(self):
        def check(rows, total, micros):
            report = dict(
                sender="client",
                errors=[],
                status="verified",
                server=dict(samples=rows),
                client=dict(samples=rows),
            )
            budget.verify_traffic(report, total, micros)
            return report["status"]

        empty = sample()
        paid = sample(500000, data=250000)
        self.assertEqual(check([empty], 100, 250000), "failed")
        self.assertEqual(check([empty, sample(500000)], 100, 500000), "failed")
        self.assertEqual(check([empty, paid], 100, 500001), "failed")
        self.assertEqual(check([empty, paid], 250001, 500000), "failed")
        self.assertEqual(check([empty, paid], 249999, 1), "failed")
        self.assertEqual(check([empty, paid], 100, 500000), "verified")


if __name__ == "__main__":
    unittest.main()
