use l2tunnel_meters::{Table, TableError};

/// Publish local sender tuning from the latest eligible observation. The index
/// is a Common ordering channel or a Hub outer lane. Never pool ACK positions.
pub fn publish_swift_tuning(
    table: &mut Table,
    index: usize,
    sender: &l2tunnel_swift::SenderObservation,
) -> Result<(), TableError> {
    let prefix = format!("swift.sender.ch{index}");
    let (num, den) = sender.repair_ratio;
    table.put(format_args!("{prefix}.fec_num"), u64::from(num))?;
    table.put(format_args!("{prefix}.fec_den"), u64::from(den))?;
    table.put(
        format_args!("{prefix}.adaptive"),
        u64::from(sender.adaptation.is_some()),
    )?;
    if let Some(limit) = sender.flight_limit {
        table.put(format_args!("{prefix}.flight_limit"), limit as u64)?;
    }
    if let Some(p) = sender.pacing {
        for (name, value) in [
            ("pacing_ceiling_bps", p.ceiling_bps),
            ("pacing_bps", p.effective_bps),
            ("pacing_base_us", p.base_us),
            ("pacing_excess_us", p.excess_us),
            ("pacing_decision", p.decision as u64),
        ] {
            table.put(format_args!("{prefix}.{name}"), value)?;
        }
    }
    if let Some(w) = sender.adaptation {
        if let Some(value) = w.source_retry_permille {
            table.put(format_args!("{prefix}.source_retry_permille"), value)?;
        }
        for (name, value) in [
            ("decision", w.decision as u64),
            ("sample_us", w.interval_us),
            ("sample_sources", w.sources),
            ("retry_permille", w.retry_permille),
            ("reports", w.reports),
            ("missing", w.missing),
            ("acknowledged", w.acknowledged),
        ] {
            table.put(format_args!("{prefix}.{name}"), value)?;
        }
    }
    Ok(())
}
