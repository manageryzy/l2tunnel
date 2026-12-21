"""Private Swift plan fixture generation with two independent CLI validations."""

import json
import struct

# record_configuration.rs Descriptor::{encoded,decode}, encode_common, encode_swift.
# CompleteV2 uses two 628-byte direction slots after its 16-byte header.
HEADER = b"L2RC\x02\x01\x02\x00"  # Swift, full duplex.
DIRECTIONS = (16, 16 + 628)
COMMON_BYTES = 272
MUX_OFFSET = 6 * 8


def descriptor(path):
    plan = json.loads(path.read_text())
    if (
        plan["backend"] != "common_records_v2"
        or len(plan["catalog"]) != 1
        or plan["initial_index"] != 0
    ):
        raise ValueError("one Common v2 descriptor required")
    data = bytearray.fromhex(plan["catalog"][0])
    if len(data) != 1272 or not data.startswith(HEADER):
        raise ValueError("unexpected Swift descriptor layout")
    return plan, data


def number(data, offset):
    return struct.unpack_from(">Q", data, offset)[0]


def width(data):
    widths = set()
    for offset in DIRECTIONS:
        # Restrict this adapter to the lab's TUN/system TCP/DRR/learned mapping.
        if struct.unpack_from(">5Q", data, offset) != (2, 1, 2, 2, 3):
            raise ValueError("unexpected Common traffic or mapping profile")
        widths.update(
            (number(data, offset + MUX_OFFSET), number(data, offset + COMMON_BYTES))
        )
    if len(widths) != 1:
        raise ValueError("Swift and MUX channel widths disagree")
    return widths.pop()


def base(source, destination, channels):
    """Change the input fixture before plan tune validates and encodes it."""
    plan, data = descriptor(source)
    if width(data) != 4 or channels not in (1, 2, 4):
        raise ValueError("unsupported source or requested width")
    for offset in DIRECTIONS:
        for local in (MUX_OFFSET, COMMON_BYTES):
            struct.pack_into(">Q", data, offset + local, channels)
    plan["catalog"] = [data.hex()]
    destination.write_text(json.dumps(plan))
    return destination


def inspect(path, args, channels, cmd):
    """Validate both roles, including returned bytes outside the role envelope."""
    _, expected = descriptor(path)
    if width(expected) != channels or any(
        number(expected, start + COMMON_BYTES + 5 * 8) != 0 for start in DIRECTIONS
    ):
        raise ValueError("tuning changed Common channels or enabled repair")
    return validate_both(expected, args, cmd, channels, "off")


def enable_delivery(path):
    """Opt the local pair into the existing canonical per-direction window."""
    plan, data = descriptor(path)
    width(data)
    for offset in DIRECTIONS:
        start = offset + COMMON_BYTES - 13 * 8
        if any(data[start : start + 13 * 8]):
            raise ValueError("expected disabled native window")
        maximum = number(data, offset + 13 * 8)
        if not 1 <= maximum <= 65535:
            raise ValueError("invalid maximum packet size")
        struct.pack_into(
            ">13Q",
            data,
            start,
            1,
            100_000_000,
            60_000,
            1,
            2_000_000,
            100,
            131_072,
            4_194_304,
            4096,
            maximum,
            4_194_304,
            1_000_000,
            25_000_000,
        )
    plan["catalog"] = [data.hex()]
    path.write_text(json.dumps(plan))


def inspect_delivery(path, args, cmd):
    _, expected = descriptor(path)
    if any(
        number(expected, start + COMMON_BYTES - 13 * 8) != 1 for start in DIRECTIONS
    ):
        raise ValueError("delivery window missing")
    return validate_both(expected, args, cmd, width(expected), "template")


def validate_both(expected, args, cmd, channels, repair):
    runtime_only = {
        "--device",
        "--session-admission-key-file",
        "--session-cookie-key-file",
        "--control-socket",
        "--listen",
        "--remote",
    }
    for arm, role in zip(args, ("responder", "initiator"), strict=True):
        command = [arm[0], "inspect-common-transaction-plan", "--role", arm[1]]
        for option, value in zip(arm[2::2], arm[3::2], strict=True):
            if option not in runtime_only:
                command += [option, value]
        report, page = [
            json.loads(line)
            for line in cmd(command).splitlines()
            if line.startswith("{")
        ]
        initial = bytes.fromhex(report["initial"])
        if (
            report["event"] != "secure_udp_common_plan"
            or report["validated"] is not True
            or report["role"] != role
            or report["carrier"] != "tcp"
            or page["configurations"] != [report["initial"]]
            or initial[:16] + initial[48:] != expected
        ):
            raise ValueError(
                "Common CLI inspection disagrees with requested descriptor"
            )
    return dict(
        profile="swift",
        mapping="learned_round_robin",
        channels=channels,
        repair=repair,
        inspected=["serve", "connect"],
    )
