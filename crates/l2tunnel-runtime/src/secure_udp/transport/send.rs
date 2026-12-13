//! Bootstrap tails, UDP completion accounting and control emission.

use super::*;

impl Driver {
    #[cfg(test)]
    pub(super) fn handed(
        &mut self,
        socket: &tokio::net::UdpSocket,
        bytes: usize,
        kind: performance::WireKind,
    ) -> io::Result<()> {
        let origin = self.origin;
        self.handed_sampled_via(
            |wire| try_send_udp(socket, wire),
            bytes,
            kind,
            || clock(origin, Instant::now()),
        )
    }
    fn handed_sampled_via(
        &mut self,
        mut send_wire: impl FnMut(&[u8]) -> io::Result<usize>,
        bytes: usize,
        kind: performance::WireKind,
        sample: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<()> {
        let cost = bytes
            .checked_add(self.ip)
            .ok_or_else(|| protocol("wire charge overflow"))?;
        self.bucket.charge(cost)?;
        self.performance.sent(kind, cost);
        self.outer = self.outer.checked_add(1).ok_or_else(exhausted)?;
        self.counters.wire_packets = self.counters.wire_packets.saturating_add(1);
        self.counters.wire_bytes = self.counters.wire_bytes.saturating_add(cost as u64);
        match send_wire(&self.buffers.wire[..bytes]) {
            Ok(sent) if sent == bytes => {
                self.counters.socket_accepted_packets =
                    self.counters.socket_accepted_packets.saturating_add(1);
                self.counters.socket_accepted_ip_bytes = self
                    .counters
                    .socket_accepted_ip_bytes
                    .saturating_add(cost as u64);
                if self
                    .common
                    .as_deref()
                    .is_some_and(|r| r.serializer.is_some())
                {
                    self.observe_near8_control_receipt(sample()?, cost)?;
                }
                Ok(())
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram handoff",
            )),
            Err(error) if establish::path_loss(&error) => {
                self.counters.socket_drops = self.counters.socket_drops.saturating_add(1);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
    pub(super) fn bootstrap_ip_bytes(&self) -> usize {
        let Some(runtime) = self.common.as_deref() else {
            return self.ip;
        };
        if let Some(raw) = runtime.contract.raw_outer() {
            raw.geometry().ip_tcp_bytes + raw.geometry().record_overhead_bytes
        } else if let Some(outer) = runtime.contract.maintained_outer() {
            outer.requested().geometry.bootstrap_overhead_bytes
        } else {
            self.ip + usize::from(runtime.contract.on_outer_carrier())
        }
    }
    pub(super) fn tail(&mut self, instant: Instant) -> io::Result<Option<usize>> {
        self.tail_with_cap(instant)
            .map(|value| value.map(|(bytes, _)| bytes))
    }
    pub(super) fn tail_with_cap(
        &mut self,
        instant: Instant,
    ) -> io::Result<Option<(usize, Instant)>> {
        if self.outer == u32::MAX {
            return Err(exhausted());
        }
        let bootstrap_max = self.bootstrap.max_packet_bytes();
        let enough = self.bucket.allowance() >= bootstrap_max + self.bootstrap_ip_bytes();
        let result = self.bootstrap.poll(
            instant,
            meta(self.outer, cover::Phase::Handshake),
            if enough {
                &mut self.buffers.wire
            } else {
                &mut []
            },
        );
        match result {
            Ok(Some(bytes)) => return Ok(Some((bytes, self.bootstrap.expiry()))),
            Ok(None) => {}
            Err(establish::Error::OutputTooSmall) if !enough => {}
            Err(error) => return Err(protocol(error)),
        }
        let enough =
            self.bucket.allowance() >= self.joining.max_packet_bytes() + self.bootstrap_ip_bytes();
        let result = self.joining.poll(
            instant,
            meta(self.outer, cover::Phase::Established),
            if enough {
                &mut self.buffers.wire
            } else {
                &mut []
            },
        );
        match result {
            Ok(result) => Ok(result.map(|bytes| (bytes, self.joining.expiry()))),
            Err(error)
                if !enough
                    && error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<cover::Error>())
                        == Some(&cover::Error::OutputTooSmall) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(test)]
    pub(super) fn send(
        &mut self,
        socket: &tokio::net::UdpSocket,
        now: u64,
        instant: Instant,
    ) -> io::Result<()> {
        self.send_sampled(socket, now, instant, Instant::now)
    }
    pub(super) fn send_udp_io_sampled(
        &mut self,
        socket: &mut carrier::UdpIo,
        now: u64,
        instant: Instant,
        sample: impl FnMut() -> Instant,
    ) -> io::Result<()> {
        let (raw, obfs, obfs_buf) = socket.split_send_parts();
        self.send_udp_sampled_inner(
            raw,
            |bytes| {
                if let Some(obfs) = obfs {
                    let wire_len = security::udp_obfs::OBFS_SALT_BYTES
                        .checked_add(bytes.len())
                        .ok_or_else(exhausted)?;
                    if obfs_buf.len() < wire_len {
                        obfs_buf.resize(wire_len, 0);
                    }
                    let mut salt = [0u8; security::udp_obfs::OBFS_SALT_BYTES];
                    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt)
                        .map_err(|_| io::Error::other("system randomness unavailable"))?;
                    let sealed_len = obfs
                        .seal(salt, bytes, &mut obfs_buf[..wire_len])
                        .map_err(|e| io::Error::other(format!("udp-obfs seal: {e}")))?;
                    let w = try_send_udp(raw, &obfs_buf[..sealed_len])?;
                    if w != sealed_len {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "partial obfuscated UDP write",
                        ));
                    }
                    Ok(bytes.len())
                } else {
                    try_send_udp(raw, bytes)
                }
            },
            now,
            instant,
            sample,
        )
    }
    #[cfg(test)]
    pub(super) fn send_sampled(
        &mut self,
        socket: &tokio::net::UdpSocket,
        now: u64,
        instant: Instant,
        sample: impl FnMut() -> Instant,
    ) -> io::Result<()> {
        self.send_udp_sampled_inner(
            socket,
            |bytes| try_send_udp(socket, bytes),
            now,
            instant,
            sample,
        )
    }
    fn send_udp_sampled_inner(
        &mut self,
        socket: &tokio::net::UdpSocket,
        mut send_wire: impl FnMut(&[u8]) -> io::Result<usize>,
        now: u64,
        instant: Instant,
        mut sample: impl FnMut() -> Instant,
    ) -> io::Result<()> {
        self.common_runtime()?;
        self.performance.counters.send_calls =
            self.performance.counters.send_calls.saturating_add(1);
        self.performance.checked(now);
        let mut emitted = 0;
        let mut receive_check = instant;
        let mut first_send_poll = now;
        self.credit_observe_udp(socket)?;
        for _ in 0..self.config.work.send_batch {
            // Whole Common writes advance their actual Engine at completion.
            // The next iteration must use the same injected clock again before
            // touching any owner; the previous batch timestamp is no longer current.
            let instant = sample().max(instant);
            let now = clock(self.origin, instant)?.max(now);
            if !self.check_expiry(now)? {
                break;
            }
            // Eligibility and debit use the same physical poll time.
            self.bucket.refill(now)?;
            if emitted == 0 {
                first_send_poll = now;
            }
            // An outbound burst can span multiple receive intervals on a busy CPU.
            // Return to the normal fair selector at a whole-datagram boundary.
            if emitted > 0
                && self.ingress.left > 0
                && instant.saturating_duration_since(receive_check)
                    >= self.config.work.receive_interval
            {
                receive_check = instant;
                match socket2::SockRef::from(socket).peek_sender() {
                    Ok(_) => {
                        self.ingress.observed_udp = true;
                        if let Some(trace) = self
                            .common
                            .as_deref_mut()
                            .and_then(|runtime| runtime.reverse_trace.as_mut())
                        {
                            trace.udp_send_yield(now, emitted, now.saturating_sub(first_send_poll));
                        }
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => break,
                    // A peek can consume an asynchronous UDP error. Account for
                    // it exactly as the normal nonblocking receive path would.
                    Err(error) if establish::path_loss(&error) => {
                        self.ingress.left -= 1;
                        self.counters.socket_receive_errors =
                            self.counters.socket_receive_errors.saturating_add(1);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(bytes) = self.tail(instant)? {
                let origin = self.origin;
                self.handed_sampled_via(
                    &mut send_wire,
                    bytes,
                    performance::WireKind::Bootstrap,
                    || clock(origin, sample().max(instant)),
                )?;
                emitted += 1;
                continue;
            }
            if self.outer == u32::MAX {
                return Err(exhausted());
            }
            if let Some(bytes) = self.prepare_control(now)? {
                let origin = self.origin;
                self.handed_sampled_via(
                    &mut send_wire,
                    bytes,
                    performance::WireKind::Control,
                    || clock(origin, sample().max(instant)),
                )?;
                emitted += 1;
                continue;
            }
            let origin = self.origin;
            if !self.send_common_user_sampled(now, &mut send_wire, || {
                clock(origin, sample()).map(|at| at.max(now))
            })? {
                break;
            }
            emitted += 1;
        }
        if emitted == self.config.work.send_batch {
            self.performance.counters.send_batch_limit_hits = self
                .performance
                .counters
                .send_batch_limit_hits
                .saturating_add(1);
        }
        Ok(())
    }
    pub(super) fn prepare_control(&mut self, now: u64) -> io::Result<Option<usize>> {
        // Unreliable session credit goes first; it never enters a stream.
        if let Some(bytes) = self.prepare_credit(now)? {
            return Ok(Some(bytes));
        }
        let Some(emission) = self
            .control
            .poll(
                duration(now),
                self.bucket.allowance(),
                &mut self.buffers.control_wire,
            )
            .map_err(protocol)?
        else {
            return Ok(None);
        };
        let sealed = self
            .records
            .seal(
                Class::Control,
                meta(self.outer, cover::Phase::Established),
                &self.buffers.control_wire[..emission.bytes],
                &mut self.buffers.seal,
                &mut self.buffers.wire,
            )
            .map_err(record_error)?;
        if sealed.bytes + self.ip != emission.wire_bytes {
            return Err(protocol("control service full-wire accounting mismatch"));
        }
        self.counters.control_number = Some(sealed.number);
        self.counters.control_generation = Some(sealed.generation);
        Ok(Some(sealed.bytes))
    }
}
