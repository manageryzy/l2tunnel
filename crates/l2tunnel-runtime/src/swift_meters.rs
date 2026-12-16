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
    if let Some(w) = sender.adaptation {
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
