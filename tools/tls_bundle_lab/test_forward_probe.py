"""Source contracts for the private three-endpoint forwarding observer."""

import unittest

from tools.tls_bundle_lab import forward_probe as probe
from tools.tls_bundle_lab.private_source import ROOT


class ForwardProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {}
        for path, transform in probe.TRANSFORMS.items():
            original = (ROOT / path).read_text()
            cls.files[path.name] = transform(original)

    def ordered(self, name, *items):
        text = self.files[name]
        start = 0
        for line in items:
            self.assertIn(line, text[start:], (name, line))
            start = text.index(line, start) + len(line)

    def test_private_chain_is_observational_and_fails_on_drift(self):
        self.assertEqual(len(self.files), 7)
        for path, transform in probe.TRANSFORMS.items():
            with self.subTest(path=path):
                original = (ROOT / path).read_text()
                self.assertNotIn("LAB_FORWARD_CHALLENGE", original)
                self.assertNotIn("LabForward", original)
                self.assertNotEqual(self.files[path.name], original)
                if transform is not probe.runtime:
                    with self.assertRaises(ValueError):
                        transform("")

    def test_forward_tuple_and_whole_authenticated_record_only(self):
        self.ordered(
            "lib.rs",
            "record.len() != 49",
            "record[..4] != 45u32.to_be_bytes()",
            "hub::session_pipeline::TAG_DIRECT_RAW",
            "Self::packet(&record[5..])",
            "packet.len() != 44",
            "packet[9] != 17",
            "packet[6] & 0xbf != 0",
            "packet[7] != 0",
            "packet[20..22] != 5112u16.to_be_bytes()",
            "packet[22..24] != 5112u16.to_be_bytes()",
            "LAB_FORWARD_CHALLENGE",
            "LAB_FORWARD_SOURCE",
            "LAB_FORWARD_DEST",
            "source != target",
            "packet[12..16] != src",
            "packet[16..20] != dst",
            "packet[28..36] != challenge",
            "u64::from_be_bytes(packet[36..]",
            "ring::digest::SHA256, packet",
            "digest.as_ref().chunks_exact(8)",
            "u64::from_be_bytes(bytes",
            "challenge: u64::from_be_bytes(*challenge)",
            'eprintln!("HF_{stage} {} {} {x} {y} {z} {a} {b} {c} {d}", self.marker, self.challenge)',
        )
        self.ordered(
            "session_pipeline.rs",
            "TAG_DIRECT_RAW =>",
            "if strongly_authenticated && self.record_epoch == 1",
            "prof.protection == HubProtectionSuite::OuterTransportOnly",
            "self.layer == PacketLayer::Ip",
            'crate::lab_hub_probe("OPEN", 0, body)',
            "delivered_packets.push(body.to_vec())",
            "TAG_DIRECT_LZ4 =>",
        )

    def test_dispatch_and_arrival_only_after_acceptance(self):
        self.ordered(
            "scheduler.rs",
            "fn dispatch(",
            "LabForward::frame(&bytes)",
            "writer.publish(|| s.send.try_send(frame)).ok()?;",
            "s.send.try_send(frame).ok()?;",
            'item.emit(if repair { "REPAIR" } else { "ISSUE" }, seq, i as u64, s.epoch)',
            "Event::Received(i, epoch, f, advanced)",
            "filter(|s| s.epoch == epoch)",
            "LabForward::frame(&f.payload)",
            "self.input.insert(f.seq, f.payload, f.dependency)?;",
            'item.emit("RX", f.seq, i as u64, epoch)',
        )
        self.ordered(
            "records.rs",
            "if end == record.bytes.len()",
            "r.consumed.try_reserve()",
            'lab_hub_frame("READ", record.seq, &record.bytes)',
            "buf.put_slice(&record.bytes[r.pos..end])",
            "permit.send(record.seq)",
        )

    def test_dequeued_current_source_and_accepted_to_peer_only(self):
        self.ordered(
            "server.rs",
            "FabricCommand::ClientPacket { source, packet, terminal, .. } =>",
            "let current = lanes.is_current(source);",
            "if current && let Some(item)",
            'item.emit("INGRESS", u64::from(source.peer_id.0), 0, 0)',
            "fabric.settle_client_packet(source, &packet.bytes, current, terminal)",
        )
        self.ordered(
            "fabric.rs",
            "match router.route_from_peer(peer_id, packet)",
            "IngressRouteAction::ToPeer { peer } =>",
            "if let Some(tx) = self.clients.get(&peer)",
            'item.emit("FORWARD_TRY", u64::from(peer_id.0), u64::from(peer.0), 0)',
            "let outcome = tx.try_send_outcome(packet.to_vec())",
            "if outcome == PortAdmission::Accepted",
            'item.emit("FORWARD", u64::from(peer_id.0), u64::from(peer.0), 0)',
            "IngressRouteAction::Drop(_) =>",
        )
        self.assertEqual(self.files["fabric.rs"].count('"FORWARD"'), 1)

    def test_only_actual_native_ip_write_can_emit_success(self):
        self.ordered(
            "attachment.rs",
            "matches!(path, IoPath::Native)",
            "dev.layer() == l2tunnel_device::PacketLayer::Ip",
            'lab_hub_probe("CLIENT_TRY", 0, packet)',
            "let result = dev.transmit(packet)",
            "if trace && result.is_ok()",
            'lab_hub_probe("CLIENT_OK", 0, packet)',
            "io::ErrorKind::Interrupted => transmit()",
        )
