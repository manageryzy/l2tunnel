//! Live-tuning controls on the Connection page (docs/modules/live-tuning.md,
//! decisions 1 and 10): FEC on or off, the repair rate, the device MTU and
//! the path MTU of the running session. The service lists what the
//! session's authenticated catalog allows and resolves the chosen setting;
//! this panel never builds catalog entries itself.
use crate::model::{Command, Model, TuningKey};
use eframe::egui;
use l2tunnel_client_core::local::{TuningSetting, TuningView};

/// The setting being edited, before Apply.
#[derive(Clone, Debug, Default)]
pub struct TuneForm {
    pub(crate) session: Option<TuningKey>,
    /// Chosen setting; `None` shows the current one.
    pub chosen: Option<TuningSetting>,
    /// Last repair rate chosen, restored when FEC is turned back on.
    pub rate: Option<String>,
    /// Staged upload speed budget (Mbit/s); `None` follows the live session.
    pub upload_mbps: Option<u32>,
    /// Staged download speed budget (Mbit/s); `None` follows the live session.
    pub download_mbps: Option<u32>,
}

/// Repair rates (every choice except `off`).
fn rates(view: &TuningView) -> Vec<&str> {
    view.repair
        .iter()
        .map(String::as_str)
        .filter(|repair| *repair != "off")
        .collect()
}

/// The rate FEC turns on with: the last chosen, the current one, or the
/// lowest available.
fn fec_rate(view: &TuningView, form: &TuneForm) -> Option<String> {
    let rates = rates(view);
    form.rate
        .as_deref()
        .filter(|rate| rates.contains(rate))
        .or_else(|| {
            view.current
                .as_ref()
                .map(|current| current.repair.as_str())
                .filter(|rate| rates.contains(rate))
        })
        .or_else(|| rates.first().copied())
        .map(str::to_owned)
}

/// Whether the session can switch to `setting`.
pub fn reachable(view: &TuningView, setting: &TuningSetting) -> bool {
    view.entries.contains(setting)
}

fn words(repair: &str) -> String {
    if repair == "off" {
        "off (ARQ only)".to_owned()
    } else {
        format!("{repair} repair per source")
    }
}

/// Draw the quick live-tuning section inside the Connection page's Protocol &
/// Live tuning card; returns the exchanges it needs.
pub fn show(
    ui: &mut egui::Ui,
    model: &mut Model,
    form: &mut TuneForm,
    connected: bool,
) -> Vec<Command> {
    let session = model.session_key();
    if form.session != session {
        *form = TuneForm {
            session,
            ..TuneForm::default()
        };
    }
    let mut commands = model.refresh_tuning();
    ui.add_space(4.0);
    let Some(mut view) = model.tuning().cloned() else {
        if !connected {
            ui.weak("Connect first; tuning choices come from the running session.");
        } else if let Some(error) = model.tuning_error().map(str::to_owned) {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    format!("Live tuning is unavailable: {error}"),
                );
                if ui.button("Retry").clicked() {
                    commands.extend(model.retry_tuning());
                }
            });
        } else if model.tuning_loading() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak("Loading live tuning choices…");
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.weak("Live tuning choices not loaded.");
                if ui.button("Retry").clicked() {
                    commands.extend(model.retry_tuning());
                }
            });
        }
        commands.extend(speed_budget(ui, model, form, connected));
        return commands;
    };
    let Some(current) = view.current.clone() else {
        ui.weak("The active protocol has no tunable FEC or packet-size controls.");
        commands.extend(speed_budget(ui, model, form, connected));
        return commands;
    };
    // A negotiated setting can be outside the suggested presets. Include
    // it in the controls for Reset without adding a reachable target.
    if !view.repair.contains(&current.repair) {
        view.repair.push(current.repair.clone());
    }
    if !view.device_mtu.contains(&current.device_mtu) {
        view.device_mtu.push(current.device_mtu);
    }
    if !view.path_mtu.contains(&current.path_mtu) {
        view.path_mtu.push(current.path_mtu);
    }
    if form.chosen.as_ref() == Some(&current) {
        form.chosen = None;
    }
    let mut chosen = form.chosen.clone().unwrap_or_else(|| current.clone());
    let rates = rates(&view);
    let mut edited = false;

    egui::Grid::new("tuning-controls")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            ui.label("Forward error correction");
            let mut fec = chosen.repair != "off";
            let can_toggle = view.repair.iter().any(|repair| repair == "off") && !rates.is_empty();
            ui.horizontal_wrapped(|ui| {
                if can_toggle {
                    let fec_label = if fec { "Enabled" } else { "Off (ARQ only)" };
                    let toggle = ui.checkbox(&mut fec, fec_label);
                    if toggle.changed() {
                        edited = true;
                        chosen.repair = if fec {
                            fec_rate(&view, form).unwrap_or_else(|| "off".to_owned())
                        } else {
                            "off".to_owned()
                        };
                    }
                }
                if fec && rates.len() > 1 {
                    egui::ComboBox::from_id_salt("tuning-repair")
                        .selected_text(words(&chosen.repair))
                        .show_ui(ui, |ui| {
                            for rate in &rates {
                                if ui
                                    .selectable_label(chosen.repair == *rate, words(rate))
                                    .clicked()
                                {
                                    edited = true;
                                    chosen.repair = (*rate).to_owned();
                                    form.rate = Some((*rate).to_owned());
                                }
                            }
                        });
                } else if can_toggle {
                    if fec {
                        ui.weak(format!("· {}", words(&chosen.repair)));
                    }
                } else {
                    ui.label(words(&chosen.repair));
                    ui.weak("(fixed by plan)");
                }
            });
            ui.end_row();

            ui.label("Device MTU (inner)");
            if view.device_mtu.len() > 1 {
                egui::ComboBox::from_id_salt("tuning-device-mtu")
                    .selected_text(format!("{} bytes", chosen.device_mtu))
                    .show_ui(ui, |ui| {
                        for mtu in &view.device_mtu {
                            if ui
                                .selectable_value(
                                    &mut chosen.device_mtu,
                                    *mtu,
                                    format!("{mtu} bytes"),
                                )
                                .changed()
                            {
                                edited = true;
                            }
                        }
                    });
            } else {
                ui.horizontal(|ui| {
                    ui.label(format!("{} bytes", chosen.device_mtu));
                    ui.weak("(fixed by plan)");
                });
            }
            ui.end_row();

            ui.label("Path MTU (outer)");
            if view.path_mtu.len() > 1 {
                egui::ComboBox::from_id_salt("tuning-path-mtu")
                    .selected_text(format!("{} bytes", chosen.path_mtu))
                    .show_ui(ui, |ui| {
                        for mtu in &view.path_mtu {
                            if ui
                                .selectable_value(
                                    &mut chosen.path_mtu,
                                    *mtu,
                                    format!("{mtu} bytes"),
                                )
                                .changed()
                            {
                                edited = true;
                            }
                        }
                    });
            } else {
                ui.horizontal(|ui| {
                    ui.label(format!("{} bytes", chosen.path_mtu));
                    ui.weak("(fixed by plan)");
                });
            }
            ui.end_row();
        });

    if let Some(device) = &view.device {
        let value = |mtu: Option<u32>| mtu.map_or_else(|| "—".to_owned(), |mtu| mtu.to_string());
        let mut line = format!(
            "Device MTU set by service: {} (protocol needs {})",
            value(device.applied),
            value(device.wanted)
        );
        if device.failures > 0 {
            line.push_str(&format!(
                "; {} change(s) failed{}",
                device.failures,
                device
                    .last_error
                    .as_ref()
                    .map_or_else(String::new, |error| format!(", last: {error}"))
            ));
            ui.colored_label(ui.visuals().warn_fg_color, line);
        } else {
            ui.weak(line);
        }
    }

    if edited {
        // Clear any separate protocol-list radio selection so both controls stay consistent.
        model.select_target(None);
    }
    let changed = chosen != current;
    form.chosen = changed.then(|| chosen.clone());
    let ok = reachable(&view, &chosen);
    if view.entries.iter().any(|entry| entry != &current) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let ready = connected && !model.busy() && changed && ok;
            let btn = if ready {
                crate::pages::primary_button("Apply tuning")
            } else {
                egui::Button::new("Apply tuning")
            };
            if ui.add_enabled(ready, btn).clicked() {
                commands.extend(model.tune(chosen.clone()));
            }
            if changed && ui.button("Reset").clicked() {
                form.chosen = None;
            }
            if !changed {
                ui.colored_label(egui::Color32::from_rgb(90, 190, 110), "Active");
            } else if !ok {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "This combination is not in the session's catalog.",
                );
            } else if model.busy() {
                ui.spinner();
                ui.weak("Applying tuning…");
            } else {
                ui.colored_label(ui.visuals().selection.bg_fill, "Pending change");
            }
        });
    }
    commands.extend(speed_budget(ui, model, form, connected));
    commands
}

const BYTES_PER_MBIT: u64 = 125_000;

/// Edit directional wire caps. The peer still checks negotiated support.
fn speed_budget(
    ui: &mut egui::Ui,
    model: &mut Model,
    form: &mut TuneForm,
    connected: bool,
) -> Vec<Command> {
    let mut commands = Vec::new();
    let Some(snapshot) = model.status().and_then(|s| s.observation.as_ref()) else {
        return commands;
    };
    let Some((send, receive)) = snapshot.editable_wire_budget_bytes() else {
        return commands;
    };
    let credit = snapshot.common.as_ref().and_then(|c| c.credit);
    let display = |bytes: u64| -> u32 {
        let mbps = bytes.saturating_add(BYTES_PER_MBIT / 2) / BYTES_PER_MBIT;
        u32::try_from(mbps).unwrap_or(10_000).clamp(1, 10_000)
    };
    let mut up = form.upload_mbps.or_else(|| send.map(display)).unwrap_or(0);
    let mut down = form
        .download_mbps
        .or_else(|| receive.map(display))
        .unwrap_or(0);

    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);
    ui.strong("Speed budget");
    if let (Some(up), Some(down)) = (send, receive) {
        ui.weak(format!("Effective upload / download  {up} / {down} B/s"));
    } else if let Some(hub) = &snapshot.hub {
        let label = |bps: u64| {
            if bps == 0 {
                "unlimited".to_string()
            } else {
                format!("{bps} bit/s")
            }
        };
        ui.weak(format!(
            "Effective upload / download  {} / {}",
            label(hub.rate_budget_bps),
            label(hub.receive_rate_budget_bps)
        ));
        ui.weak("Enter a finite cap for each unset direction.");
    }
    egui::Grid::new("tuning-speed-budget")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            ui.label("Upload / Download cap");
            ui.horizontal_wrapped(|ui| {
                ui.label("Up");
                if ui
                    .add(
                        egui::DragValue::new(&mut up)
                            .range(u32::from(send.is_some())..=10_000)
                            .speed(5.0)
                            .suffix(" Mb/s"),
                    )
                    .changed()
                {
                    form.upload_mbps = (up != 0).then_some(up);
                }
                ui.label("Down");
                if ui
                    .add(
                        egui::DragValue::new(&mut down)
                            .range(u32::from(receive.is_some())..=10_000)
                            .speed(5.0)
                            .suffix(" Mb/s"),
                    )
                    .changed()
                {
                    form.download_mbps = (down != 0).then_some(down);
                }
            });
            ui.end_row();

            ui.label("Presets");
            ui.horizontal_wrapped(|ui| {
                for (label, u, d) in [
                    ("100/10", 100_u32, 10_u32),
                    ("200/20", 200, 20),
                    ("300/30", 300, 30),
                    ("500/50", 500, 50),
                    ("1000/100", 1_000, 100),
                    ("500 sym", 500, 500),
                    ("1 Gb/s sym", 1_000, 1_000),
                ] {
                    if ui.small_button(label).clicked() {
                        form.upload_mbps = Some(u);
                        form.download_mbps = Some(d);
                    }
                }
            });
            ui.end_row();
        });

    // Only explicit edits are whole Mbit/s. Rounding the untouched value
    // changes the peer's cap on every unrelated update.
    let bytes = |mbps: u32| u64::from(mbps) * BYTES_PER_MBIT;
    let send_rate = form.upload_mbps.map(bytes).or(send);
    let receive_rate = form.download_mbps.map(bytes).or(receive);
    if send_rate == send {
        form.upload_mbps = None;
    }
    if receive_rate == receive {
        form.download_mbps = None;
    }
    let dirty = form.upload_mbps.is_some() || form.download_mbps.is_some();
    let busy = model.rate_budget_busy();

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let pair = send_rate.zip(receive_rate);
        let ready = connected && dirty && !busy && pair.is_some();
        let btn = if ready {
            crate::pages::primary_button("Apply budget")
        } else {
            egui::Button::new("Apply budget")
        };
        if ui.add_enabled(ready, btn).clicked()
            && let Some((send_rate, receive_rate)) = pair
        {
            commands.extend(model.set_rate_budget(send_rate, receive_rate));
        }
        if dirty && !busy && ui.button("Reset").clicked() {
            form.upload_mbps = None;
            form.download_mbps = None;
        }
        if busy {
            ui.spinner();
            ui.weak("Updating both peers…");
        } else if !dirty {
            ui.colored_label(egui::Color32::from_rgb(90, 190, 110), "Active");
        } else {
            ui.colored_label(ui.visuals().selection.bg_fill, "Pending change");
        }
    });
    if let Some(error) = model.rate_budget_error() {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            format!("Speed budget update failed: {error}"),
        );
    }
    if let Some(warning) = credit
        .as_ref()
        .and_then(|credit| clamped_udp_buffer_warning(send.max(receive).unwrap_or(0), credit))
    {
        ui.add_space(4.0);
        ui.colored_label(ui.visuals().warn_fg_color, warning);
    }
    commands
}

/// Detect when Linux (or another OS) clamped `SO_RCVBUF`/`SO_SNDBUF` far below
/// what a >100 Mbit/s session requested, which can cause silent kernel UDP drops.
pub fn clamped_udp_buffer_warning(
    peak_rate_bps: u64,
    credit: &l2tunnel_client_core::secure_udp::common_status::CreditStatus,
) -> Option<String> {
    if peak_rate_bps <= 12_500_000 {
        return None;
    }
    let mut notes = Vec::new();
    // Linux reports 2x the requested value on getsockopt; divide by 2 for usable bytes.
    if let (Some(req), Some(raw)) = (
        credit.requested_receive_buffer,
        credit.receive_buffer_readback,
    ) {
        let usable = raw / 2;
        if usable < req.min(2 << 20) / 2 {
            notes.push(format!(
                "SO_RCVBUF {} KiB (requested {} MiB)",
                usable / 1024,
                (req / (1 << 20)).max(1)
            ));
        }
    }
    if let (Some(req), Some(raw)) = (credit.requested_send_buffer, credit.send_buffer_readback) {
        let usable = raw / 2;
        if usable < req.min(2 << 20) / 2 {
            notes.push(format!(
                "SO_SNDBUF {} KiB (requested {} MiB)",
                usable / 1024,
                (req / (1 << 20)).max(1)
            ));
        }
    }
    if notes.is_empty() {
        return None;
    }
    Some(format!(
        "Kernel clamped UDP socket buffer ({}); high-BDP traffic may see kernel drops. Run with CAP_NET_ADMIN or raise net.core.rmem_max / net.core.wmem_max.",
        notes.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel::live_tuning::{Repair, Setting};

    fn view() -> TuningView {
        let quarter = Repair::Rate {
            numerator: 1,
            denominator: 4,
        };
        let eighth = Repair::Rate {
            numerator: 1,
            denominator: 8,
        };
        let at = |repair, device_mtu| Setting {
            repair,
            device_mtu,
            path_mtu: 1500,
        };
        TuningView::new(
            true,
            Some(at(quarter, 1400)),
            [
                at(quarter, 1400),
                at(Repair::Off, 1400),
                at(eighth, 1400),
                at(quarter, 1280),
            ],
            None,
        )
    }

    #[test]
    fn fec_turns_back_on_with_the_last_rate_then_the_current_one() {
        let view = view();
        assert_eq!(rates(&view), ["1/8", "1/4"]);
        let mut form = TuneForm::default();
        assert_eq!(fec_rate(&view, &form).as_deref(), Some("1/4"));
        form.rate = Some("1/8".into());
        assert_eq!(fec_rate(&view, &form).as_deref(), Some("1/8"));
        form.rate = Some("1/2".into());
        assert_eq!(fec_rate(&view, &form).as_deref(), Some("1/4"));
    }

    #[test]
    fn only_catalog_combinations_are_reachable() {
        let view = view();
        let setting = |repair: &str, device_mtu| TuningSetting {
            repair: repair.into(),
            device_mtu,
            path_mtu: 1500,
        };
        assert!(reachable(&view, &setting("off", 1400)));
        assert!(reachable(&view, &setting("1/4", 1280)));
        assert!(!reachable(&view, &setting("off", 1280)));
    }

    #[test]
    fn clamped_udp_buffer_warning_flags_high_bdp_clamps_only()
    -> Result<(), Box<dyn std::error::Error>> {
        use l2tunnel_client_core::secure_udp::common_status::CreditStatus;
        let mut credit: CreditStatus = serde_json::from_value(serde_json::json!({
            "configured_datagrams": [64, 16384],
            "effective_datagrams": [64, 16384],
            "requested_receive_buffer": 33_554_432,
            "receive_buffer_readback": 212_992,
            "requested_send_buffer": 4_194_304,
            "send_buffer_readback": 212_992,
            "configured_bytes": [98304, 33_554_432],
            "configured_period_micros": [10000, 250000],
            "processed": 0,
            "granted_limit": 64,
            "granted_bytes": 98304,
            "drain": [0, 0],
            "allowance_bytes": 106496,
            "allowance_readback": true,
            "issued": 0,
            "frozen": false,
            "anomalies": [0, 0, 0]
        }))?;
        // <=100 Mb/s does not warn.
        assert!(clamped_udp_buffer_warning(12_500_000, &credit).is_none());
        // >100 Mb/s with 212 KiB kernel readback warns for both RCVBUF and SNDBUF.
        let warning =
            clamped_udp_buffer_warning(62_500_000, &credit).ok_or("expected clamp warning")?;
        assert!(warning.contains("SO_RCVBUF"), "{warning}");
        assert!(warning.contains("SO_SNDBUF"), "{warning}");
        // Once kernel grants >= 2 MiB usable (4 MiB raw Linux readback), warning clears.
        credit.receive_buffer_readback = Some(8 << 20);
        credit.send_buffer_readback = Some(8 << 20);
        assert!(clamped_udp_buffer_warning(62_500_000, &credit).is_none());
        Ok(())
    }
}
