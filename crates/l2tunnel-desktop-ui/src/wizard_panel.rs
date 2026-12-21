//! Quick Setup Wizard modal for the Desktop GUI:
//! crawls a target cover domain (e.g. `google.com`), generates fresh matched
//! server + client credentials and profiles, and outputs a ready-to-paste
//! `l2tunnel://v1/connect?...` share link + server command.
use crate::model::Model;
use crate::profiles::{Editor, ProfileState};
use eframe::egui;
use l2tunnel_client_core::local::wizard::{
    self, CrawlReport, TlsBundle, WizardCarrier, WizardRequest, WizardResult,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

/// State of the Quick Setup Wizard window.
pub struct WizardState {
    /// Whether the wizard window is currently open.
    pub open: bool,
    /// Profile name.
    pub name: String,
    /// Selected carrier string (`quic-like`, `tls-like`, `media-like`, `openvpn-like`, `tcp`, `quic`).
    pub carrier: String,
    /// Physical TCP/TLS connections. Other carriers retain their own defaults.
    bundle: Option<TlsBundle>,
    /// Target domain whose appearance to crawl/imitate (e.g. `google.com`).
    pub look_like: String,
    /// Public server IP:PORT.
    pub server: String,
    /// Client TUN CIDR (e.g. `10.231.0.2/30`).
    pub tun_client: String,
    /// Optional local client bind IP:PORT for maintained `tcp`/`quic`.
    pub client_bind: String,
    /// Output directory where `server/` and `client/` bundles are written.
    pub output_dir: String,
    /// Whether to crawl `look_like` live during generation.
    pub live_crawl: bool,
    /// In-flight background crawl receiver.
    crawl_rx: Option<Receiver<Result<CrawlReport, String>>>,
    /// Latest crawl result.
    pub crawl_result: Option<CrawlReport>,
    /// Last crawl error.
    pub crawl_error: Option<String>,
    /// In-flight background generation receiver.
    gen_rx: Option<Receiver<Result<WizardResult, String>>>,
    discard_generation: bool,
    /// Latest generated wizard bundle.
    pub result: Option<WizardResult>,
    /// Last generation error.
    pub error: Option<String>,
}

impl std::fmt::Debug for WizardState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WizardState")
            .field("open", &self.open)
            .field("name", &self.name)
            .field("carrier", &self.carrier)
            .field("bundle", &self.bundle)
            .field("look_like", &self.look_like)
            .field("server", &self.server)
            .finish()
    }
}

impl Default for WizardState {
    fn default() -> Self {
        let default_dir = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("l2tunnel-wizard");
        Self {
            open: false,
            name: "google-tls".to_owned(),
            carrier: "openvpn-like".to_owned(),
            bundle: None,
            look_like: "google.com".to_owned(),
            server: "192.168.1.10:443".to_owned(),
            tun_client: "10.231.0.2/30".to_owned(),
            client_bind: "127.0.0.1:43101".to_owned(),
            output_dir: default_dir.display().to_string(),
            live_crawl: true,
            crawl_rx: None,
            crawl_result: None,
            crawl_error: None,
            gen_rx: None,
            discard_generation: false,
            result: None,
            error: None,
        }
    }
}

impl WizardState {
    fn clear_generation(&mut self) {
        self.result = None;
        self.error = None;
        // A background writer may still own the output directory. Drain it
        // before starting another generation, without displaying stale links.
        self.discard_generation = self.gen_rx.is_some();
    }

    fn reset_connections(&mut self) {
        self.bundle = None;
        self.clear_generation();
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.crawl_rx {
            match rx.try_recv() {
                Ok(Ok(report)) => {
                    self.crawl_result = Some(report);
                    self.crawl_error = None;
                    self.crawl_rx = None;
                }
                Ok(Err(err)) => {
                    self.crawl_error = Some(err);
                    self.crawl_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.crawl_rx = None;
                }
            }
        }
        if let Some(rx) = &self.gen_rx {
            match rx.try_recv() {
                Ok(_) if self.discard_generation => self.gen_rx = None,
                Ok(Ok(res)) => {
                    if let Some(crawl) = &res.crawl {
                        self.crawl_result = Some(crawl.clone());
                    }
                    self.result = Some(res);
                    self.error = None;
                    self.gen_rx = None;
                }
                Ok(Err(err)) => {
                    self.error = Some(err);
                    self.gen_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.gen_rx = None;
                }
            }
        }
    }

    fn start_crawl(&mut self, ctx: &egui::Context) {
        let target = self.look_like.trim().to_owned();
        if target.is_empty() {
            self.crawl_error = Some("Enter a cover domain (e.g. google.com) first.".into());
            return;
        }
        self.crawl_error = None;
        let (tx, rx) = mpsc::channel();
        self.crawl_rx = Some(rx);
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let outcome = wizard::crawl_cover_domain_blocking(&target, Duration::from_secs(5))
                .map_err(|e| e.to_string());
            let _ = tx.send(outcome);
            repaint.request_repaint();
        });
    }

    fn request(&self) -> Result<(WizardRequest, Option<TlsBundle>), String> {
        let carrier = WizardCarrier::parse(&self.carrier).map_err(|e| e.to_string())?;
        let server_endpoint: SocketAddr = self
            .server
            .trim()
            .parse()
            .map_err(|_| "Server address must be IP:PORT (e.g. 203.0.113.10:443)")?;
        let out_dir = self.output_dir.trim();
        if out_dir.is_empty() {
            return Err("Output directory is required".into());
        }
        let look_like =
            (!self.look_like.trim().is_empty()).then(|| self.look_like.trim().to_owned());
        let mut req = WizardRequest::simple(
            self.name.trim().to_owned(),
            carrier,
            server_endpoint,
            look_like,
            PathBuf::from(out_dir),
        );
        req.crawl = self.live_crawl;
        if !self.tun_client.trim().is_empty() {
            req.tun_client_cidr = self.tun_client.trim().to_owned();
        }
        let bundle = if carrier == WizardCarrier::Tcp {
            self.bundle
        } else {
            None
        };
        if bundle.is_none()
            && carrier.uses_maintained_policy()
            && !self.client_bind.trim().is_empty()
        {
            req.client_bind = Some(
                self.client_bind
                    .trim()
                    .parse()
                    .map_err(|_| "Client bind must be IP:PORT")?,
            );
        }
        Ok((req, bundle))
    }

    fn start_generate(&mut self, ctx: &egui::Context) {
        self.clear_generation();
        let (req, bundle) = match self.request() {
            Ok(pair) => pair,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        self.gen_rx = Some(rx);
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let outcome =
                wizard::generate_pair_with_bundle(&req, bundle).map_err(|e| e.to_string());
            let _ = tx.send(outcome);
            repaint.request_repaint();
        });
    }
}

/// Render the Quick Setup Wizard modal when `state.wizard.open` is true.
pub fn show(
    ctx: &egui::Context,
    model: &mut Model,
    state: &mut ProfileState,
) -> Vec<crate::model::Command> {
    let mut commands = Vec::new();
    state.wizard.poll_background(ctx);
    if !state.wizard.open {
        return commands;
    }
    let mut open = state.wizard.open;
    let mut save_client_now: Option<(String, l2tunnel_client_core::local::ProfileDocument)> = None;
    let mut load_client: Option<(String, l2tunnel_client_core::local::ProfileDocument)> = None;
    let mut load_server: Option<(String, l2tunnel_client_core::local::ProfileDocument)> = None;
    let mut copy_notice: Option<String> = None;

    egui::Window::new("Quick Setup Wizard (Cover Crawl & Auto-Config)")
        .id(egui::Id::new("quick-setup-wizard"))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_size([740.0, 560.0])
        .show(ctx, |ui| {
            ui.weak(
                "Crawl a public cover domain (e.g. google.com) for SNI/cover hints, generate fresh \
                 own-server & client keys + pinned TLS cert, and output a server config + one-click \
                 l2tunnel:// client share link.",
            );
            ui.add_space(6.0);

            let busy = state.wizard.crawl_rx.is_some() || state.wizard.gen_rx.is_some();
            egui::Grid::new("wizard-form")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Profile name");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wizard.name)
                            .hint_text("google-tls")
                            .desired_width(280.0),
                    );
                    ui.end_row();

                    ui.label("Carrier");
                    let previous_carrier = state.wizard.carrier.clone();
                    egui::ComboBox::from_id_salt("wizard-carrier")
                        .width(280.0)
                        .selected_text(&state.wizard.carrier)
                        .show_ui(ui, |ui| {
                            for (val, desc) in [
                                ("quic-like", "quic-like (UDP QUIC cover, NAT-friendly)"),
                                ("tls-like", "tls-like (UDP TLS cover, NAT-friendly)"),
                                ("media-like", "media-like (UDP RTP/media cover)"),
                                ("stun-like", "stun-like (UDP RFC 8489 STUN cover)"),
                                ("openvpn-like", "openvpn-like (UDP + TLS 1.3 SNI + Pin)"),
                                ("tcp", "tcp (TCP/TLS 1.3 + SNI + Pin)"),
                                ("https", "https (HTTPS / HTTP/2 + SNI + Pin)"),
                                ("quic", "quic (Genuine Quinn QUIC + Pin)"),
                                ("raw-packet", "raw-packet (Fake TCP IPv4 + SNI + Pin)"),
                            ] {
                                ui.selectable_value(&mut state.wizard.carrier, val.to_owned(), desc);
                            }
                        });
                    if state.wizard.carrier != previous_carrier {
                        state.wizard.reset_connections();
                    }
                    ui.end_row();

                    if state.wizard.carrier == "tcp" {
                        ui.label("TCP/TLS connections");
                        let previous = state.wizard.bundle;
                        ui.horizontal(|ui| {
                            for (width, label) in [(None, "1"), (Some(TlsBundle::Two), "2"), (Some(TlsBundle::Four), "4")] {
                                ui.selectable_value(&mut state.wizard.bundle, width, label);
                            }
                        });
                        if previous != state.wizard.bundle {
                            state.wizard.clear_generation();
                        }
                        ui.end_row();
                    }

                    ui.label("Look-like domain");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.wizard.look_like)
                                .hint_text("google.com")
                                .desired_width(280.0),
                        );
                        if ui
                            .add_enabled(!busy, egui::Button::new("Crawl Domain"))
                            .clicked()
                        {
                            state.wizard.start_crawl(ctx);
                        }
                    });
                    ui.end_row();

                    ui.label("Server address (IP:port)");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wizard.server)
                            .hint_text("203.0.113.10:443")
                            .desired_width(280.0),
                    );
                    ui.end_row();

                    if state.wizard.bundle.is_some() {
                        ui.label("Client local bind");
                        ui.weak("Automatic for each connection. Both endpoints require bundle support.");
                        ui.end_row();
                    } else if matches!(state.wizard.carrier.as_str(), "tcp" | "quic") {
                        ui.label("Client local bind (IP:port)");
                        ui.add(
                            egui::TextEdit::singleline(&mut state.wizard.client_bind)
                                .hint_text("127.0.0.1:43101")
                                .desired_width(280.0),
                        );
                        ui.end_row();
                    }

                    ui.label("Client TUN CIDR");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wizard.tun_client)
                            .hint_text("10.231.0.2/30")
                            .desired_width(280.0),
                    );
                    ui.end_row();

                    ui.label("Output directory");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wizard.output_dir)
                            .desired_width(420.0),
                    );
                    ui.end_row();

                    ui.label("Probe domain live");
                    ui.checkbox(
                        &mut state.wizard.live_crawl,
                        "Crawl target domain TLS 1.3 / ALPN / UDP-QUIC during generation",
                    );
                    ui.end_row();
                });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let gen_btn = if !busy {
                    crate::pages::primary_button("Generate Server Config & Client Link")
                } else {
                    egui::Button::new("Generate Server Config & Client Link")
                };
                if ui.add_enabled(!busy, gen_btn).clicked() {
                    state.wizard.start_generate(ctx);
                }
                if busy {
                    ui.spinner();
                    ui.label("Working…");
                }
            });

            if let Some(err) = &state.wizard.crawl_error {
                ui.colored_label(ui.visuals().warn_fg_color, format!("Crawl notice: {err}"));
            }
            if let Some(err) = &state.wizard.error {
                ui.colored_label(ui.visuals().error_fg_color, err);
            }

            if let Some(report) = &state.wizard.crawl_result {
                ui.add_space(4.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong(format!(
                        "Crawled {}:{} ({})",
                        report.domain, report.port, report.resolved_addr
                    ));
                    ui.label(format!(
                        "TLS: {} · ALPN: {} · Cipher: {} · UDP/QUIC: {}",
                        report.tls_version,
                        report.alpn.as_deref().unwrap_or("none"),
                        report.cipher_suite,
                        if report.udp_quic_observed { "active" } else { "no reply" }
                    ));
                    ui.weak(format!(
                        "Recommended SNI: {} · Cover: {} (tunnel auth still uses fresh pinned own-server keys)",
                        report.recommended_sni, report.recommended_cover
                    ));
                });
            }

            if let Some(res) = &state.wizard.result {
                ui.add_space(8.0);
                ui.separator();
                ui.strong("Generated Bundle Ready");
                if let Some(note) = &res.crawl_note {
                    ui.weak(note);
                }
                if let Some(pin) = &res.server_pin {
                    ui.small(format!(
                        "Own-server TLS pin (--server-pin): {pin} · SNI: {}",
                        res.sni.as_deref().unwrap_or("(disabled)")
                    ));
                }

                ui.add_space(4.0);
                if let Some(width) = state.wizard.bundle {
                    ui.label(format!("Client share link for {} TCP/TLS connections. Android Common does not support this link.", width.lanes()));
                } else {
                    ui.label("Client Share Link");
                }
                let mut uri_ro = res.share_uri.clone();
                ui.add(
                    egui::TextEdit::multiline(&mut uri_ro)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal_wrapped(|ui| {
                    let can_save_direct = model
                        .capability(l2tunnel_client_core::local::Feature::Profiles)
                        .is_ok()
                        && !model.busy();
                    let save_btn = if can_save_direct {
                        crate::pages::primary_button("💾 Save Client Profile")
                    } else {
                        egui::Button::new("💾 Save Client Profile")
                    };
                    if ui
                        .add_enabled(can_save_direct, save_btn)
                        .on_hover_text("Save this client profile directly to the service in one click")
                        .clicked()
                    {
                        save_client_now = Some((res.name.clone(), res.client_profile.clone()));
                    }
                    if ui.button("Copy Client Link").clicked() {
                        ctx.copy_text(res.share_uri.clone());
                        copy_notice = Some("Copied full provisioning client share link.".into());
                    }
                    if ui.button("Copy Public Link (No Secrets)").clicked() {
                        ctx.copy_text(res.public_share_uri.clone());
                        copy_notice = Some("Copied public share link.".into());
                    }
                    if ui.button("Load Client Profile into Editor").clicked() {
                        load_client = Some((res.name.clone(), res.client_profile.clone()));
                    }
                    if ui.button("Load Server Profile into Editor").clicked() {
                        load_server = Some((format!("{}-server", res.name), res.server_profile.clone()));
                    }
                });

                ui.add_space(4.0);
                ui.label(format!(
                    "Server Command (saved in {}):",
                    res.server_dir.display()
                ));
                let mut cmd_ro = res.server_command.clone();
                ui.add(
                    egui::TextEdit::multiline(&mut cmd_ro)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Copy Server Command").clicked() {
                    ctx.copy_text(res.server_command.clone());
                    copy_notice = Some("Copied server command.".into());
                }
            }
        });

    state.wizard.open = open;
    if let Some(notice) = copy_notice {
        model.notice = notice;
    }
    if let Some((name, doc)) = save_client_now {
        commands.extend(
            model.change_profile(l2tunnel_client_core::local::ProfileChange::Save {
                name,
                document: doc,
                expected_revision: None,
            }),
        );
        state.wizard.open = false;
    } else if let Some((name, doc)) = load_client {
        state.editor = Some(Editor::from_document(name, doc));
        state.wizard.open = false;
        model.notice = "Loaded generated client profile into editor; click Save to install.".into();
    } else if let Some((name, doc)) = load_server {
        state.editor = Some(Editor::from_document(name, doc));
        state.wizard.open = false;
        model.notice = "Loaded generated server profile into editor; click Save to install.".into();
    }
    if !state.wizard.open {
        state.wizard.reset_connections();
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wizard_connections_keep_single_bind_and_use_dynamic_bundles() -> Result<(), String> {
        let mut state = WizardState {
            carrier: "tcp".into(),
            client_bind: "192.0.2.8:43101".into(),
            ..WizardState::default()
        };
        let fixed: SocketAddr = "192.0.2.8:43101".parse().map_err(|_| "invalid test bind")?;
        let (single, width) = state.request()?;
        assert_eq!(width, None);
        assert_eq!(single.client_bind, Some(fixed));
        for width in [TlsBundle::Two, TlsBundle::Four] {
            state.bundle = Some(width);
            let (req, selected) = state.request()?;
            assert_eq!(req.carrier, WizardCarrier::Tcp);
            assert_eq!(req.client_bind, None);
            assert_eq!(selected, Some(width));
        }
        state.reset_connections();
        let (single, width) = state.request()?;
        assert_eq!(width, None);
        assert_eq!(single.client_bind, Some(fixed));
        Ok(())
    }

    #[test]
    fn wizard_connections_ignore_other_carriers_and_discard_stale_results() -> Result<(), String> {
        let mut state = WizardState {
            carrier: "quic".into(),
            bundle: Some(TlsBundle::Four),
            ..WizardState::default()
        };
        let (req, selected) = state.request()?;
        assert_eq!(selected, None);
        assert!(req.client_bind.is_some());
        let (tx, rx) = mpsc::channel();
        state.gen_rx = Some(rx);
        state.reset_connections();
        tx.send(Err("stale".into())).map_err(|_| "closed")?;
        state.poll_background(&egui::Context::default());
        assert!(state.gen_rx.is_none());
        assert!(state.error.is_none());
        assert_eq!(state.bundle, None);
        Ok(())
    }
}
