//! Strong exact native device receipts on the existing Common control owner.
use super::*;
use l2tunnel::{
    record_configuration::{DirectionProfile, NativeWindow},
    record_engine as engine,
};

impl Driver {
    pub(super) fn configure_common_native_receipts(&mut self) -> io::Result<()> {
        if self.common.is_none() {
            return Ok(());
        }
        for epoch in self.common_epochs().into_iter().flatten() {
            let record = self.transaction.engine(epoch)?;
            let config = record.configuration();
            let send = config
                .descriptor()
                .local(common_contract::mg_role(self.info.role))
                .send();
            if matches!(send.common().native_window(), NativeWindow::Delivery(_)) {
                let scope = common_actions::common_scope(epoch, config)?;
                let channels = send.channels();
                if matches!(send.profile(), DirectionProfile::Swift(_)) {
                    self.control
                        .register_channel_prefixes(envelope_scope(scope), channels)?;
                } else {
                    self.control
                        .register_record_receipts(envelope_scope(scope), channels)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn submit_common_native_receipts(&mut self, now: u64) -> io::Result<()> {
        if self.common.is_none() {
            return Ok(());
        }
        self.configure_common_native_receipts()?;
        // Give both active and draining readers a chance at the first free
        // control slot. Bound the turn to one submission per epoch.
        let epochs = self.common_epochs();
        let turn = self
            .common
            .as_deref()
            .ok_or_else(|| protocol("native receipts lost owner"))?
            .native_receipt_turn;
        for i in [turn, 1 - turn] {
            let Some(epoch) = epochs[i] else {
                continue;
            };
            let record = self.transaction.engine(epoch)?;
            let Some(delivery) = record.pending_native_delivery() else {
                continue;
            };
            let scope = common_actions::common_scope(epoch, record.configuration())?;
            let id = delivery.identity();
            let receive = record
                .configuration()
                .descriptor()
                .local(common_contract::mg_role(self.info.role))
                .receive();
            let width = usize::from(receive.channels());
            let channel = u16::from(id.channel.0);
            let receipt = if matches!(receive.profile(), DirectionProfile::Swift(_)) {
                control::NativeReceipt::ChannelPrefix {
                    channel,
                    records: id.record.0.checked_add(1).ok_or_else(exhausted)?,
                }
            } else {
                control::NativeReceipt::Record {
                    channel,
                    record: id.record.0,
                }
            };
            let accepted = self.submit(
                now,
                scope,
                control::Body::NativeReceipt {
                    lane: mg::LaneId(LANE),
                    receipt,
                },
                delivery.deadline().0.min(self.lease),
                true,
            )?;
            if accepted.is_some() {
                self.transaction
                    .entry(epoch)?
                    .native_delivery_queued(delivery)
                    .map_err(protocol)?;
                let runtime = self
                    .common
                    .as_deref_mut()
                    .ok_or_else(|| protocol("native delivery lost runtime"))?;
                runtime.native_receipt_turn = 1 - i;
                if matches!(receipt, control::NativeReceipt::Record { .. }) {
                    runtime.native_work[(epoch.0 % 2) as usize] = width;
                }
            }
        }
        Ok(())
    }
    pub(super) fn receive_common_native_delivery(
        &mut self,
        now: u64,
        scope: Scope,
        lane: mg::LaneId,
        receipt: control::NativeReceipt,
    ) -> io::Result<()> {
        if self.common.is_none() || lane != mg::LaneId(LANE) || !self.scope_registered(scope) {
            return Err(protocol("native delivery has no registered Common scope"));
        }
        let epoch = core::Epoch(scope.epoch.0);
        let owner = self.transaction.engine(epoch)?;
        if common_actions::common_scope(epoch, owner.configuration())? != scope {
            return Err(protocol("native delivery configuration differs"));
        }
        let send = owner
            .configuration()
            .descriptor()
            .local(common_contract::mg_role(self.info.role))
            .send();
        if !matches!(send.common().native_window(), NativeWindow::Delivery(_)) {
            return Err(protocol("unexpected native feedback"));
        }
        let swift = matches!(send.profile(), DirectionProfile::Swift(_));
        let now = engine::Tick(now);
        let mut entry = self.transaction.entry(epoch)?;
        match receipt {
            control::NativeReceipt::ChannelPrefix { channel, records } if swift => entry
                .accept_native_prefix(now, now, channel, records)
                .map_err(protocol),
            control::NativeReceipt::Record { channel, record } if !swift => {
                let id = l2tunnel_codec::aligned_receiver::RecordIdentity {
                    channel: l2tunnel_codec::aligned_receiver::ChannelId(
                        u8::try_from(channel).map_err(protocol)?,
                    ),
                    record: l2tunnel_codec::aligned_receiver::RecordId(record),
                };
                entry.accept_native_delivery(now, now, id).map_err(protocol)
            }
            _ => Err(protocol("native receipt policy mismatch")),
        }
    }
}
