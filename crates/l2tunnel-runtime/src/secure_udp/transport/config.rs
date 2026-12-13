//! Local validation and peer digest inputs for the authenticated Common contract.

use super::*;

impl TransactionSettings {
    /// Check the exact authenticated limits against an actual runtime template.
    pub fn validate(self, runtime: Config) -> io::Result<()> {
        self.protocol.validate().map_err(invalid)?;
        if self.max_operation_ms == 0
            || u128::from(self.max_operation_ms) > runtime.lifetime.lease.as_millis()
            || self.retained_bytes == 0
        {
            return Err(invalid("transaction lifetime or retained-storage contract"));
        }
        u64::try_from(self.retained_bytes).map_err(invalid)?;
        Ok(())
    }
}

impl Config {
    /// Validate finite scalar/algorithm bounds without network, keys or clocks.
    pub fn validate(&self) -> io::Result<()> {
        self.validate_rolling_work()?;
        if self.rolling_fragments.is_some() {
            return Err(invalid(
                "Rolling fragmentation requires explicit Common selection",
            ));
        }
        if self.connection_ingress.is_some() {
            return Err(invalid(
                "connection input custody requires explicit Common selection",
            ));
        }
        if self.rolling_ingress.is_some() {
            return Err(invalid(
                "Rolling input custody requires explicit Common selection",
            ));
        }
        if self.ack_coalescing.is_some() {
            return Err(invalid(
                "ACK coalescing requires an explicit Common Benchmark selection",
            ));
        }
        if self.rolling_work.is_some() {
            return Err(invalid(
                "rolling work is selected only by the common record contract",
            ));
        }
        self.send.validate().map_err(invalid)?;
        self.receive.validate().map_err(invalid)?;
        if !(256..=65_535).contains(&self.path_mtu)
            || self.send.records.layer != self.receive.records.layer
            || self.send.records.max_native != self.receive.records.max_native
            || !(1..=65_535).contains(&self.send.records.max_native)
            || self.send.records.codec.datagram_bytes
                < swift::FEEDBACK_HEADER + 2 * swift::MAX_REQUESTS
            || self.receive.records.codec.datagram_bytes
                < swift::FEEDBACK_HEADER + 2 * swift::MAX_REQUESTS
            || self.control_epoch.0 == 0
            || self.data_epoch.0 == 0
            || self.policy.transaction_micros == 0
            || !(1..=64).contains(&self.policy.max_outbound)
            || !(1..=1024).contains(&self.native.pending_packets)
            || !(self.send.records.max_native..=MAX_QUEUE).contains(&self.native.pending_bytes)
            || self.native.stall_timeout.is_zero()
            || self.work.receive_interval.is_zero()
            || self.work.receive_interval > Duration::from_secs(1)
            || !(1..=4096).contains(&self.work.receive_packets)
            || [
                self.work.send_batch,
                self.work.native_read_batch,
                self.work.native_write_batch,
            ]
            .iter()
            .any(|value| !(1..=4096).contains(value))
            || self.wire.burst_bytes > MAX_QUEUE
            || self.lifetime.lease.is_zero()
            || self.lifetime.ping_interval.is_zero()
            || self.lifetime.pong_timeout.is_zero()
            || self.report_interval.is_some_and(|value| value.is_zero())
            || !(1..=security::MAX_BODY_BYTES).contains(&self.security.max_body_bytes)
            || !(1..=security::MAX_PACKETS_PER_KEY).contains(&self.security.packets_per_key)
            || !(1..=security::MAX_BODY_BYTES_PER_KEY)
                .contains(&self.security.max_body_bytes_per_key)
            || self.security.max_body_bytes as u64 > self.security.max_body_bytes_per_key
            || self.control.recovery.max_source_bytes < control::HEADER_BYTES + mg::HEADER_LEN
        {
            return Err(invalid("secure UDP transport resource/format bounds"));
        }
        for direction in [self.send, self.receive] {
            if direction.records.codec.datagram_bytes > self.security.max_body_bytes {
                return Err(invalid("Swift exceeds declared common body ceiling"));
            }
            direction
                .records
                .channels
                .checked_mul(direction.records.codec.flow_sources)
                .and_then(|count| count.checked_mul(direction.records.codec.datagram_bytes))
                .ok_or_else(|| invalid("Swift aggregate retention overflow"))?;
        }
        let maximum = self
            .control
            .recovery
            .max_source_bytes
            .checked_add(recovery::DATA_HEADER_BYTES + self.control_wrapper_bytes())
            .ok_or_else(|| invalid("control source size overflow"))?;
        if maximum > self.security.max_body_bytes {
            return Err(invalid("control exceeds declared common body ceiling"));
        }
        for duration in [
            self.lifetime.lease,
            self.lifetime.ping_interval,
            self.lifetime.pong_timeout,
            self.native.stall_timeout,
        ] {
            u64::try_from(duration.as_micros()).map_err(invalid)?;
        }
        if [
            self.lifetime.lease,
            self.lifetime.ping_interval,
            self.lifetime.pong_timeout,
            self.native.stall_timeout,
            self.work.receive_interval,
        ]
        .into_iter()
        .chain(self.report_interval)
        .any(|value| value.as_micros() == 0)
        {
            return Err(invalid(
                "runtime timers require at least one effective microsecond",
            ));
        }
        // Reuse maintained recovery/service validation without reserving crypto owners.
        delivery::Service::new(
            self.control,
            delivery::Binding {
                session: mg::SessionId([1; 16]),
                lane: mg::LaneId(LANE),
                local_role: mg::Role::Client,
                control_epoch: self.control_epoch.0,
            },
            Duration::ZERO,
            self.lifetime.lease,
        )
        .map_err(invalid)?;
        if let Some(settings) = self.streams {
            settings.validate(self.control, self.path_mtu, self.lifetime.lease)?;
            for stream in streams::Stream::ALL {
                streams::delivery_binding(
                    delivery::Binding {
                        session: mg::SessionId([1; 16]),
                        lane: mg::LaneId(LANE),
                        local_role: mg::Role::Client,
                        control_epoch: self.control_epoch.0,
                    },
                    stream,
                )
                .map_err(invalid)?;
            }
        }
        Ok(())
    }
    /// Canonical local contract; the parent combines both roles in global order.
    pub fn canonical_digest(&self) -> io::Result<core::ConfigDigest> {
        self.contract_digest(false)
    }
    /// Fixed runtime inventory independent of explicitly mutable data policy.
    /// Native layer/packet limits remain bound. The caller must also bind the
    /// actual carrier, trust, catalog and preparation resources in its envelope.
    /// This local digest alone is not authenticated peer or staging authority.
    pub fn immutable_contract_digest(&self) -> io::Result<core::ConfigDigest> {
        self.contract_digest(true)
    }
    fn contract_digest(&self, normalized: bool) -> io::Result<core::ConfigDigest> {
        self.validate()?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let domain: &[u8] = match (normalized, self.streams.is_some()) {
            (false, false) => b"l2tunnel/secure-udp-native-contract/v1\0",
            (false, true) => b"l2tunnel/secure-udp-native-contract/streamed-v1\0",
            (true, false) => b"l2tunnel/secure-udp-native-envelope/v1\0",
            (true, true) => b"l2tunnel/secure-udp-native-envelope/streamed-v1\0",
        };
        hash.update(domain);
        let mut number = |value: u64| hash.update(&value.to_be_bytes());
        for direction in [self.send, self.receive] {
            let r = direction.records;
            let c = r.codec;
            // One inventory preserves legacy bytes and explicitly classifies
            // every field for the separate fixed-envelope digest.
            for (value, mutable) in [
                (r.channels as u64, true),
                (
                    if r.layer == records::Layer::Ethernet {
                        1
                    } else {
                        2
                    },
                    false,
                ),
                (r.max_native as u64, false),
                (direction.bytes_per_second, true),
                (c.datagram_bytes as u64, true),
                (c.window as u64, true),
                (u64::from(c.repair_numerator), true),
                (u64::from(c.repair_denominator), true),
                (c.flow_sources as u64, true),
                (c.queue_bytes as u64, true),
                (c.max_packet as u64, false),
                (c.flush_micros, true),
                (c.feedback_micros, true),
                (c.tail_micros, true),
                (c.min_rto_micros, true),
                (c.max_rto_micros, true),
            ] {
                number(if normalized && mutable { 0 } else { value });
            }
        }
        let a = self.control.recovery;
        for value in [
            if normalized { 0 } else { self.path_mtu as u64 },
            self.policy.transaction_micros,
            self.policy.max_outbound as u64,
            self.security.max_body_bytes as u64,
            self.security.packets_per_key,
            self.security.max_body_bytes_per_key,
            self.control_epoch.0,
            self.data_epoch.0,
            self.wire.burst_bytes as u64,
            self.work.receive_packets as u64,
            self.work.send_batch as u64,
            self.work.native_read_batch as u64,
            self.work.native_write_batch as u64,
            self.native.pending_packets as u64,
            self.native.pending_bytes as u64,
            a.max_source_bytes as u64,
            a.send_bytes as u64,
            a.receive_bytes as u64,
            a.send_records as u64,
            a.receive_records as u64,
            a.max_retries as u64,
            self.control.packets_per_interval as u64,
            self.control.bytes_per_interval as u64,
            self.control.wire_overhead as u64,
        ] {
            number(value);
        }
        for duration in [
            self.work.receive_interval,
            self.native.stall_timeout,
            self.lifetime.lease,
            self.lifetime.ping_interval,
            self.lifetime.pong_timeout,
            self.control.interval,
            a.initial_rto,
            a.maximum_rto,
            a.ack_delay,
        ] {
            number(duration.as_secs());
            number(u64::from(duration.subsec_nanos()));
        }
        if let Some(settings) = self.streams {
            number(u64::from(streams::VERSION));
            number(streams::HEADER_BYTES as u64);
            for (stream, entry) in streams::Stream::ALL.into_iter().zip(settings.streams) {
                number(stream as u64);
                let binding = streams::delivery_binding(
                    delivery::Binding {
                        session: mg::SessionId([1; 16]),
                        lane: mg::LaneId(LANE),
                        local_role: mg::Role::Client,
                        control_epoch: self.control_epoch.0,
                    },
                    stream,
                )
                .map_err(invalid)?;
                number(binding.control_epoch);
                // Delivery fields equal the already hashed global base except
                // this exact wrapper charge; validate rejects any divergence.
                for value in [
                    entry.delivery.wire_overhead as u64,
                    if normalized { 0 } else { entry.path_mtu as u64 },
                    entry.max_message_bytes as u64,
                    entry.max_outbound_messages as u64,
                    entry.max_outbound_bytes as u64,
                    u64::from(entry.max_fragments),
                    entry.max_reassembly_bytes as u64,
                    entry.max_incomplete_messages as u64,
                    entry.work_per_call as u64,
                    entry.message_lifetime.as_secs(),
                    u64::from(entry.message_lifetime.subsec_nanos()),
                ] {
                    number(value);
                }
            }
        }
        let mut bytes = [0; 32];
        bytes.copy_from_slice(hash.finish().as_ref());
        Ok(core::ConfigDigest(bytes))
    }
    fn control_wrapper_bytes(&self) -> usize {
        if self.streams.is_some() {
            streams::HEADER_BYTES
        } else {
            0
        }
    }
}
