//! Stored profiles in the GUI (DGUI-10): the Management section, the profile
//! editor window and the key files a profile names. A profile is the
//! validated run options (owner decision 2026-11-23). The editor gives the
//! common options labels, groups, choices and a file chooser (usability
//! review 2026-11-24); other options stay raw rows. The service refuses
//! unrunnable saves.
use crate::browse::{self, Browser};
use crate::model::{Action, Command, Model};
use crate::profile_fields::{self, FIELDS, GROUPS, Kind, Validation};
use eframe::egui;
use l2tunnel_client_core::local::{
    self, Feature, PROFILE_VERSION, ProfileChange, ProfileDocument, ProfileRole,
    validate_profile_name,
};
use l2tunnel_client_core::{carriers::CARRIER_IDS, hub_config};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Largest importable document (one save request is at most 4096 bytes).
const IMPORT_LIMIT: u64 = 4096;
/// Width of an editor input.
const INPUT_WIDTH: f32 = 360.0;

// The carrier and device fields have different meanings for each topology.
// Preserve unfinished edits without submitting hidden values to another owner.
#[derive(Debug, Default)]
struct Draft {
    values: BTreeMap<String, String>,
    extra: Vec<(String, String)>,
}

/// Editor state.
#[derive(Debug, Default)]
pub struct Editor {
    /// Stored name and revision when replacing; `None` creates.
    pub original: Option<(String, u64)>,
    /// Profile name.
    pub name: String,
    /// Server profile (`serve` or `hub-serve` options).
    pub serve: bool,
    /// Multi-client Hub v2 profile (`hub-connect` or `hub-serve`).
    pub hub: bool,
    drafts: BTreeMap<&'static str, Draft>,
    pending_import: Option<local::share_uri::PendingCommonImport>,
    /// Values of the labeled options.
    pub values: BTreeMap<String, String>,
    /// Other options as raw rows.
    pub extra: Vec<(String, String)>,
    /// Waiting for this profile to load (`duplicate` makes a new one).
    pub waiting: Option<(String, bool)>,
    /// A `ProfileChange::Save` is currently in flight; keep the editor open
    /// until the service confirms acceptance.
    pub saving: bool,
    /// Last refusal or transport error from saving this profile.
    pub save_error: Option<String>,
    /// Destination path for exporting this profile directly from the editor.
    pub export_path: String,
    /// Opt-in flag for including private credentials in a copied `l2tunnel://` share URI.
    pub share_include_secrets: bool,
}
impl Editor {
    /// A new client profile with the usual fixed choices filled in.
    pub fn template() -> Self {
        Self {
            values: [
                ("--record-profile", "common"),
                ("--carrier", "quic-like"),
                ("--noise-profile", "ik"),
                ("--layer", "tun"),
                ("--duplex", "full"),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
            ..Self::default()
        }
    }
    fn select_role(&mut self, hub: bool, serve: bool) {
        let key = |hub, serve| match (hub, serve) {
            (false, _) => "common",
            (true, false) => "hub-connect",
            (true, true) => "hub-serve",
        };
        let current = key(self.hub, self.serve);
        let target = key(hub, serve);
        if current != target {
            self.drafts.insert(
                current,
                Draft {
                    values: std::mem::take(&mut self.values),
                    extra: std::mem::take(&mut self.extra),
                },
            );
            if let Some(saved) = self.drafts.remove(target) {
                self.values = saved.values;
                self.extra = saved.extra;
            } else if !hub {
                self.values = Self::template().values;
            }
            self.save_error = None;
            self.share_include_secrets = false;
        }
        self.hub = hub;
        self.serve = serve;
    }

    /// Split a stored document into labeled values and other rows.
    pub fn from_document(name: String, document: ProfileDocument) -> Self {
        let mut editor = Self {
            name,
            serve: matches!(document.role, ProfileRole::Serve | ProfileRole::HubServe),
            hub: matches!(
                document.role,
                ProfileRole::HubConnect | ProfileRole::HubServe
            ),
            ..Self::default()
        };
        for (key, value) in document.options {
            let labeled = if editor.hub {
                key == "--config"
                    || (!editor.serve && HUB_FIELDS.iter().any(|(opt, _, _)| *opt == key))
            } else {
                profile_fields::find(&key).is_some()
            };
            if labeled {
                editor.values.insert(key, value);
            } else {
                editor.extra.push((key, value));
            }
        }
        editor
    }
    fn carrier(&self) -> String {
        self.value("--carrier").unwrap_or_default()
    }
    fn value(&self, option: &str) -> Option<String> {
        self.values.get(option).cloned().or_else(|| {
            self.extra
                .iter()
                .find(|(key, _)| key.trim() == option)
                .map(|(_, value)| value.clone())
        })
    }
    /// The document the editor describes, checked like the service does.
    pub fn document(&self) -> Result<ProfileDocument, String> {
        validate_profile_name(self.name.trim()).map_err(str::to_owned)?;
        let carrier = self.carrier();
        let mut options = BTreeMap::new();
        for (key, value) in &self.values {
            let shown = if self.hub {
                true
            } else {
                profile_fields::find(key).is_none_or(|field| field.shown(self.serve, &carrier))
            };
            if shown && !value.trim().is_empty() {
                options.insert(key.clone(), value.trim().to_owned());
            }
        }
        for (key, value) in &self.extra {
            let key = key.trim();
            if key.is_empty() && value.trim().is_empty() {
                continue;
            }
            if options
                .insert(key.to_owned(), value.trim().to_owned())
                .is_some()
            {
                return Err(format!("{key} appears twice"));
            }
        }
        let role = match (self.hub, self.serve) {
            (false, false) => ProfileRole::Connect,
            (false, true) => ProfileRole::Serve,
            (true, false) => ProfileRole::HubConnect,
            (true, true) => ProfileRole::HubServe,
        };
        let document = ProfileDocument {
            version: PROFILE_VERSION,
            role,
            options,
        };
        if self.hub {
            hub_config::validate_hub_document(&document).map_err(|e| e.to_string())?;
        } else {
            document.validate().map_err(str::to_owned)?;
        }
        Ok(document)
    }
    /// Hard errors (block Save) and advisory warnings (do not block Save).
    pub fn validation(&self) -> Validation {
        let mut out = Validation::default();
        if let Err(reason) = validate_profile_name(self.name.trim()) {
            out.errors.push(format!("Name: {reason}"));
        }
        if self.hub {
            match self.value("--config") {
                Some(path) if !path.trim().is_empty() => {
                    if !Path::new(path.trim()).is_file() {
                        out.warnings
                            .push(format!("Hub config file not found yet: {}", path.trim()));
                    }
                }
                _ => out.errors.push(
                    "Hub profile requires --config (client-*.json or hub-server.json)".into(),
                ),
            }
        } else {
            let field_check = profile_fields::validate(
                self.serve,
                |option| self.value(option),
                |path| Path::new(path).is_file(),
            );
            out.errors.extend(field_check.errors);
            out.warnings.extend(field_check.warnings);
        }
        if out.errors.is_empty()
            && let Err(reason) = self.document()
        {
            out.errors.push(reason);
        }
        out
    }
}

/// Profile page state kept by the window.
#[derive(Debug, Default)]
pub struct ProfileState {
    /// Open editor.
    pub editor: Option<Editor>,
    /// Open file chooser.
    pub browser: Option<Browser>,
    /// Import/export file path.
    pub file: String,
    /// Pasted `l2tunnel://v1/connect?...` URI to import.
    pub share_uri_input: String,
    /// Profile awaiting a second click to delete.
    pub confirm: Option<String>,
    /// Connect card selection.
    pub choice: String,
    /// Keys section: profile whose key files are shown.
    pub keys_of: String,
    /// Key generation form.
    pub generate: Generate,
    /// Quick Setup Wizard modal state.
    pub wizard: crate::wizard_panel::WizardState,
}

/// Local key generation form.
#[derive(Debug, Default)]
pub struct Generate {
    /// 0 member identity, 1 Noise pair, 2 shared secret.
    pub kind: u8,
    /// Private (or output) file.
    pub private: String,
    /// Public file.
    pub public: String,
}

/// Read a document file for import.
pub fn read_document(path: &Path) -> Result<ProfileDocument, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut text = String::new();
    file.take(IMPORT_LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if text.len() as u64 > IMPORT_LIMIT {
        return Err(format!(
            "{} is larger than {IMPORT_LIMIT} bytes",
            path.display()
        ));
    }
    let document: ProfileDocument =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    document.validate().map_err(str::to_owned)?;
    Ok(document)
}

/// Open the editor on a new profile.
pub fn open_new(state: &mut ProfileState) {
    state.editor = Some(Editor::template());
}

/// Management "Profiles" section: one card per profile.
pub fn section(ui: &mut egui::Ui, model: &mut Model, state: &mut ProfileState) -> Vec<Command> {
    let mut commands = Vec::new();
    if let Err(reason) = model.capability(Feature::Profiles) {
        ui.weak(format!("Unavailable: {reason}"));
        return commands;
    }
    if model.profiles().is_none() {
        commands.extend(model.refresh_profiles());
    }
    let busy = model.busy();
    let running = crate::present::running_profile(model).map(str::to_owned);
    let list = model.profiles().map(<[_]>::to_vec).unwrap_or_default();
    for profile in &list {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(profile.name.as_str());
                ui.weak(match profile.role {
                    Some(ProfileRole::Connect) => "client",
                    Some(ProfileRole::Serve) => "server",
                    Some(ProfileRole::HubConnect) => "hub client",
                    Some(ProfileRole::HubServe) => "hub server",
                    None => "unknown role",
                });
                if profile.default {
                    ui.label("· connects when the service starts");
                }
                if running.as_deref() == Some(profile.name.as_str()) {
                    ui.colored_label(egui::Color32::from_rgb(60, 180, 90), "· running");
                }
                ui.weak(format!("· revision {}", profile.revision));
            });
            ui.label(profile.summary.as_str());
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    if profile.editable {
                        if ui.button("Edit").clicked() {
                            commands.extend(model.load_profile(profile.name.clone()));
                            state.editor = Some(Editor {
                                waiting: Some((profile.name.clone(), false)),
                                ..Editor::default()
                            });
                        }
                        if ui.button("Duplicate").clicked() {
                            commands.extend(model.load_profile(profile.name.clone()));
                            state.editor = Some(Editor {
                                waiting: Some((profile.name.clone(), true)),
                                ..Editor::default()
                            });
                        }
                        if ui
                            .button("Check")
                            .on_hover_text("Ask the service whether this profile can run")
                            .clicked()
                        {
                            commands.extend(model.check_profile(profile.name.clone()));
                        }
                        let label = if profile.default {
                            "Don't connect at start"
                        } else {
                            "Connect at service start"
                        };
                        if ui.button(label).clicked() {
                            commands.extend(model.change_profile(ProfileChange::Default {
                                name: (!profile.default).then(|| profile.name.clone()),
                            }));
                        }
                    }
                    let confirming = state.confirm.as_deref() == Some(profile.name.as_str());
                    let label = if confirming {
                        "Confirm delete"
                    } else {
                        "Delete"
                    };
                    let del_btn = if confirming {
                        crate::pages::danger_button(label)
                    } else {
                        egui::Button::new(label)
                    };
                    if ui.add(del_btn).clicked() {
                        if confirming {
                            state.confirm = None;
                            commands.extend(model.change_profile(ProfileChange::Delete {
                                name: profile.name.clone(),
                                expected_revision: profile.revision,
                            }));
                        } else {
                            state.confirm = Some(profile.name.clone());
                        }
                    }
                });
            });
        });
    }
    if model.profiles().is_none() {
        ui.weak("Loading…");
    } else if list.is_empty() {
        ui.label("No profiles yet. A profile holds everything needed to connect.");
    }
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!busy, egui::Button::new("➕ New profile"))
            .clicked()
        {
            open_new(state);
        }
        if ui
            .add(crate::pages::primary_button("✨ Quick Setup Wizard…"))
            .clicked()
        {
            state.wizard.open = true;
        }
        ui.separator();
        ui.label("Import from file");
        ui.add(
            egui::TextEdit::singleline(&mut state.file)
                .hint_text("profile.json")
                .desired_width(260.0),
        );
        if ui.button("Browse…").clicked() {
            state.browser = Some(Browser::open("import", &state.file));
        }
        if ui
            .add_enabled(!state.file.trim().is_empty(), egui::Button::new("Import"))
            .clicked()
        {
            import(model, state);
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Import Share URI");
        ui.add(
            egui::TextEdit::singleline(&mut state.share_uri_input)
                .hint_text("l2tunnel://v1/connect?... or l2tunnel://v1/hub-connect?...")
                .desired_width(360.0),
        );
        if ui
            .add_enabled(
                !state.share_uri_input.trim().is_empty(),
                egui::Button::new("Import URI"),
            )
            .clicked()
        {
            import_share_uri(model, state);
        }
    });
    ui.weak(
        "A profile holds the service's run options; keys stay files the profile names. \
         Saving needs a runnable plan.",
    );
    commands
}

fn import_share_uri(model: &mut Model, state: &mut ProfileState) {
    let raw = state.share_uri_input.trim();
    match local::share_uri::AnyShareUri::decode(raw) {
        Ok(local::share_uri::AnyShareUri::Common(parsed)) => {
            let name = parsed
                .name
                .as_deref()
                .filter(|n| validate_profile_name(n).is_ok())
                .unwrap_or("shared")
                .to_owned();
            let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(PathBuf::from);
            let key_dir = home.map(|h| h.join(".local/share/l2tunnel/shared-keys").join(&name));
            match parsed.stage_profile_document(key_dir.as_deref()) {
                Ok((document, pending_import)) => {
                    let mut editor = Editor::from_document(name, document);
                    editor.pending_import = pending_import;
                    state.editor = Some(editor);
                    state.share_uri_input.clear();
                    model.notice = if parsed.secrets.is_empty() {
                        "Imported public share URI into editor; attach/generate local client keys and Save.".into()
                    } else {
                        "Imported provisioning share URI into editor (keys written 0600); review and Save.".into()
                    };
                }
                Err(error) => model.notice = format!("Share URI import failed: {error}"),
            }
        }
        Ok(local::share_uri::AnyShareUri::Hub(hub)) => {
            let name = hub
                .name
                .as_deref()
                .filter(|n| validate_profile_name(n).is_ok())
                .unwrap_or("hub-client")
                .to_owned();
            let base = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(PathBuf::from)
                .map_or_else(
                    || std::env::temp_dir().join("l2tunnel/hub-clients"),
                    |h| h.join(".local/share/l2tunnel/hub-clients"),
                );
            let out_dir = base.join(&name);
            match hub.to_profile_document(&out_dir, Some(&name), None) {
                Ok((doc, res)) => {
                    state.share_uri_input.clear();
                    state.editor = Some(Editor::from_document(name, doc));
                    model.notice = if res.generated_keys {
                        format!(
                            "Imported public Hub v2 URI into editor (fresh keys written 0600; register noise_pub={} member_pub={} on hub-server.json). Review and click Save.",
                            res.client_noise_public_hex, res.member_public_hex,
                        )
                    } else {
                        "Imported Hub v2 provisioning URI into editor (0600). Click Save to add to daemon profiles and Connect!".into()
                    };
                }
                Err(error) => model.notice = format!("Hub share URI import failed: {error}"),
            }
        }
        Err(error) => model.notice = format!("Invalid share URI: {error}"),
    }
}

fn import(model: &mut Model, state: &mut ProfileState) {
    let path = PathBuf::from(state.file.trim());
    match read_document(&path) {
        Ok(document) => {
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| validate_profile_name(stem).is_ok())
                .unwrap_or("imported")
                .to_owned();
            state.editor = Some(Editor::from_document(name, document));
            model.notice = "Imported into the editor; review and Save.".into();
        }
        Err(reason) => model.notice = format!("Import failed: {reason}"),
    }
}

/// Draw the editor, wizard, and file chooser windows (any page); returns exchanges.
pub fn windows(ctx: &egui::Context, model: &mut Model, state: &mut ProfileState) -> Vec<Command> {
    let mut commands = crate::wizard_panel::show(ctx, model, state);
    if let Some((target, path)) = browse::show(ctx, &mut state.browser) {
        let text = path.display().to_string();
        if target == "import" {
            state.file = text;
            import(model, state);
        } else if target == "export" {
            if let Some(editor) = &mut state.editor {
                editor.export_path = text;
            }
        } else if let Some(editor) = &mut state.editor {
            editor.values.insert(target, text);
        }
    }
    // Fill an editor whose profile has arrived.
    if let Some(editor) = &mut state.editor
        && let Some((name, duplicate)) = editor.waiting.clone()
        && let Some(entry) = model.loaded_profile().filter(|entry| entry.name == name)
    {
        let mut filled = Editor::from_document(entry.name.clone(), entry.document.clone());
        if duplicate {
            filled.name = format!("{}-copy", entry.name);
        } else {
            filled.original = Some((entry.name.clone(), entry.revision));
        }
        *editor = filled;
    }
    // Close the editor only after the service confirms the save; on refusal,
    // keep the user's edits and display the reason inline.
    if let Some(editor) = &mut state.editor
        && editor.saving
    {
        match model.take_action_result(Action::Profile) {
            Some(Ok(_)) => {
                state.editor = None;
                state.browser = None;
                return commands;
            }
            Some(Err(reason)) => {
                editor.saving = false;
                editor.save_error = Some(reason);
            }
            None if !model.busy() => {
                editor.saving = false;
                editor.save_error = Some(
                    "Service changed before confirmation. Check the saved profile before retrying."
                        .into(),
                );
            }
            None => {}
        }
    }
    let Some(editor) = &mut state.editor else {
        return commands;
    };
    if model.devices().is_none() && model.capability(Feature::Devices).is_ok() {
        commands.extend(model.refresh_devices());
    }
    let title = match (&editor.waiting, &editor.original) {
        (Some((name, _)), _) => format!("Open profile {name}"),
        (None, Some((name, _))) => format!("Edit profile {name}"),
        (None, None) => "New profile".to_owned(),
    };
    let mut open = true;
    let mut close = false;
    egui::Window::new(title)
        .id(egui::Id::new("profile-editor"))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_size([920.0, 660.0])
        .show(ctx, |ui| {
            if let Some((name, _)) = &editor.waiting {
                if let Some(error) = model.profile_load_error(name) {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        format!("Could not load {name}: {error}"),
                    );
                    if ui
                        .add_enabled(model.path().is_some(), egui::Button::new("Retry"))
                        .clicked()
                    {
                        commands.extend(model.load_profile(name.clone()));
                    }
                } else {
                    ui.spinner();
                    ui.label("Loading profile…");
                }
                close = ui.button("Cancel").clicked();
                return;
            }
            // Validation and wrapped actions change height. Reserve their actual
            // space before sizing the form so the window cannot grow each frame.
            close = egui::Panel::bottom("profile-editor-actions")
                .frame(egui::Frame::NONE)
                .show(ui, |ui| {
                    footer(ui, model, editor, &mut state.browser, &mut commands)
                })
                .inner;
            egui::ScrollArea::vertical().show(ui, |ui| {
                form(ui, model, editor, &mut state.browser);
            });
        });
    if !open || close {
        state.editor = None;
        state.browser = None;
    }
    commands
}

const HUB_FIELDS: &[(&str, &str, &str)] = &[
    ("--carrier", "Carrier override", "Primary connection"),
    ("--remote", "Remote override", "IP:PORT"),
    ("--device", "Local device", "l2t0 / tap0"),
    ("--engine", "Data engine", "Requested record profile"),
    ("--tx-mux-channels", "Uplink channels", "1..=16"),
    ("--rx-mux-channels", "Downlink channels", "1..=16"),
    ("--mux-mapping", "Channel selection", "crc32 | round-robin"),
    (
        "--paired-downlink-carrier",
        "Second carrier",
        "Enables paired lanes",
    ),
    (
        "--paired-downlink-remote",
        "Second remote",
        "IP:PORT enables paired lanes",
    ),
    ("--fec", "FEC repair ratio", "off | 1/8 | 1/4 | 1/3"),
    ("--compression", "Compression", "none | lz4"),
    ("--device-mtu", "Device MTU", "Bytes"),
    ("--path-mtu", "Path MTU", "Bytes"),
    ("--quic-cc", "QUIC congestion", "bbr | cubic"),
    ("--quic-disguise", "QUIC disguise", "legacy | h3"),
    (
        "--quic-wire-defense",
        "QUIC wire defense",
        "standard | prelude | obfs | stun-prelude | stun | stun-auto",
    ),
    ("--quic-prefer-low-sport", "QUIC low sport", "true | false"),
    ("--sni", "Cover SNI", "allowed.example"),
    (
        "--tls-fragment-hello",
        "Fragment ClientHello",
        "true | false",
    ),
    ("--tcp-raw-capsule", "TCP raw capsule", "auto | on | off"),
    #[cfg(target_os = "linux")]
    (
        "--tcp-mss",
        "Outer TCP MSS",
        "536..1460 bytes, native TCP or HTTPS",
    ),
    ("--https-authority", "HTTPS :authority", "allowed.example"),
    ("--https-path", "HTTPS :path", "/api/v1/stream"),
    (
        "--obfs-key-hex",
        "Obfs key (64 hex)",
        "Required for keyed modes",
    ),
];

fn form(ui: &mut egui::Ui, model: &Model, editor: &mut Editor, browser: &mut Option<Browser>) {
    let (mut hub, mut serve) = (editor.hub, editor.serve);
    egui::Grid::new("profile-head")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .show(ui, |ui| {
            ui.label("Name");
            ui.add_enabled(
                editor.original.is_none(),
                egui::TextEdit::singleline(&mut editor.name)
                    .hint_text("office")
                    .desired_width(INPUT_WIDTH),
            );
            ui.end_row();
            ui.label("This computer is the");
            ui.horizontal(|ui| {
                ui.radio_value(&mut serve, false, "client (connects out)");
                ui.radio_value(&mut serve, true, "server (waits for a client)");
            });
            ui.end_row();
            ui.label("Topology");
            ui.horizontal(|ui| {
                ui.radio_value(&mut hub, false, "1-to-1 Common");
                ui.radio_value(&mut hub, true, "Multi-Client Hub v2");
            });
            ui.end_row();
        });
    if (editor.hub, editor.serve) != (hub, serve) {
        editor.select_role(hub, serve);
        *browser = None;
    }
    let carrier = editor.carrier();
    let devices: Vec<String> = model
        .devices()
        .unwrap_or_default()
        .iter()
        .filter(|device| device.layer.is_some())
        .map(|device| device.name.clone())
        .collect();
    if editor.hub {
        ui.add_space(10.0);
        ui.strong(if editor.serve {
            "Multi-Client Hub v2 Server"
        } else {
            "Multi-Client Hub v2 Client"
        });
        egui::Grid::new("profile-hub-group")
            .num_columns(3)
            .spacing([12.0, 6.0])
            .min_col_width(170.0)
            .show(ui, |ui| {
                ui.label("Config file *").on_hover_text("--config");
                let cfg_val = editor.values.entry("--config".to_owned()).or_default();
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [INPUT_WIDTH - 80.0, 22.0],
                        egui::TextEdit::singleline(cfg_val),
                    );
                    if ui.button("Browse").clicked() {
                        *browser = Some(Browser::open("--config", cfg_val));
                    }
                });
                ui.weak(if editor.serve {
                    "hub-server.json"
                } else {
                    "client-<name>.json"
                });
                ui.end_row();
                if !editor.serve {
                    for &(opt, label, hint) in HUB_FIELDS {
                        ui.label(label).on_hover_text(opt);
                        let val = editor.values.entry(opt.to_owned()).or_default();
                        match opt {
                            "--carrier" | "--paired-downlink-carrier" => {
                                choice(ui, opt, val, &CARRIER_IDS, Some("Use config file"))
                            }
                            "--engine" => choice(
                                ui,
                                opt,
                                val,
                                &hub_config::HUB_ENGINES,
                                Some("Use config file"),
                            ),
                            _ => {
                                ui.add_sized(
                                    [INPUT_WIDTH, 22.0],
                                    egui::TextEdit::singleline(val)
                                        .hint_text(hint)
                                        .password(opt == "--obfs-key-hex"),
                                );
                            }
                        }
                        match opt {
                            "--device-mtu" => ui.weak(format!("{:?}", hub_config::HUB_DEVICE_MTU)),
                            "--path-mtu" => ui.weak(format!("{:?}", hub_config::HUB_PATH_MTU)),
                            _ => ui.weak(hint),
                        };
                        ui.end_row();
                    }
                }
            });
    } else {
        for group in GROUPS {
            let visible: Vec<_> = FIELDS
                .iter()
                .filter(|field| field.group == group && field.shown(editor.serve, &carrier))
                .collect();
            if visible.is_empty() {
                continue;
            }
            ui.add_space(10.0);
            ui.strong(group);
            egui::Grid::new(("profile-group", group))
                .num_columns(3)
                .spacing([12.0, 6.0])
                .min_col_width(170.0)
                .show(ui, |ui| {
                    for field in visible {
                        let label = field.label(editor.serve);
                        let text = if field.required {
                            format!("{label} *")
                        } else {
                            label.to_owned()
                        };
                        ui.label(text).on_hover_text(field.option);
                        let value = editor.values.entry(field.option.to_owned()).or_default();
                        input(ui, field, value, &devices, browser);
                        ui.add(egui::Label::new(egui::RichText::new(field.help).weak()).wrap());
                        ui.end_row();
                    }
                });
        }
    }
    ui.add_space(10.0);
    let header = format!("Other options ({})", editor.extra.len());
    egui::CollapsingHeader::new(header)
        .id_salt("profile-other")
        .show(ui, |ui| {
            ui.weak("Run options without a field above, as --option and value.");
            let mut remove = None;
            for (index, (key, value)) in editor.extra.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [220.0, 22.0],
                        egui::TextEdit::singleline(key).hint_text("--option"),
                    );
                    ui.add_sized([INPUT_WIDTH, 22.0], egui::TextEdit::singleline(value));
                    if ui.button("Remove").clicked() {
                        remove = Some(index);
                    }
                });
            }
            if let Some(index) = remove {
                editor.extra.remove(index);
            }
            if ui.button("Add option").clicked() {
                editor.extra.push((String::new(), String::new()));
            }
        });
}

fn choice(
    ui: &mut egui::Ui,
    key: &str,
    value: &mut String,
    options: &[&str],
    default: Option<&str>,
) {
    egui::ComboBox::from_id_salt(key)
        .width(INPUT_WIDTH - 8.0)
        .selected_text(if value.is_empty() {
            default.unwrap_or("choose…")
        } else {
            value.as_str()
        })
        .show_ui(ui, |ui| {
            if let Some(label) = default {
                ui.selectable_value(value, String::new(), label);
            }
            for option in options {
                ui.selectable_value(value, (*option).to_owned(), *option);
            }
        });
}

fn input(
    ui: &mut egui::Ui,
    field: &profile_fields::Field,
    value: &mut String,
    devices: &[String],
    browser: &mut Option<Browser>,
) {
    match field.kind {
        Kind::Choice(values) => choice(
            ui,
            field.option,
            value,
            values,
            (!field.required).then_some("(default)"),
        ),
        Kind::File => {
            ui.horizontal(|ui| {
                let hover = if value.is_empty() {
                    "no file chosen".to_owned()
                } else {
                    value.clone()
                };
                ui.add_sized(
                    [INPUT_WIDTH + 60.0, 22.0],
                    egui::TextEdit::singleline(value).hint_text("/path/to/file"),
                )
                .on_hover_text(hover);
                if ui.button("Browse…").clicked() {
                    *browser = Some(Browser::open(field.option, value));
                }
                let path = value.trim();
                if !path.is_empty() {
                    if Path::new(path).is_file() {
                        ui.colored_label(egui::Color32::from_rgb(60, 180, 90), "✔")
                            .on_hover_text("file readable by this window");
                    } else {
                        ui.colored_label(ui.visuals().warn_fg_color, "⚠")
                            .on_hover_text(
                                "not readable by this window (the service will verify it on save)",
                            );
                    }
                }
            });
        }
        Kind::Device => {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [INPUT_WIDTH - 110.0, 22.0],
                    egui::TextEdit::singleline(value).hint_text(field.hint),
                );
                egui::ComboBox::from_id_salt("profile-device-pick")
                    .width(90.0)
                    .selected_text("pick")
                    .show_ui(ui, |ui| {
                        if devices.is_empty() {
                            ui.weak("no TUN/TAP devices");
                        }
                        for device in devices {
                            ui.selectable_value(value, device.clone(), device.as_str());
                        }
                    });
            });
        }
        Kind::Address | Kind::Number | Kind::Text => {
            ui.add_sized(
                [INPUT_WIDTH, 22.0],
                egui::TextEdit::singleline(value).hint_text(field.hint),
            );
        }
    }
}

fn default_profile_export_path(name: &str) -> String {
    let stem = if name.trim().is_empty() {
        "profile"
    } else {
        name.trim()
    };
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(format!("{stem}.json")).display().to_string()
}

fn footer(
    ui: &mut egui::Ui,
    model: &mut Model,
    editor: &mut Editor,
    browser: &mut Option<Browser>,
    commands: &mut Vec<Command>,
) -> bool {
    let mut close = false;
    if let Some(error) = &editor.save_error {
        ui.colored_label(ui.visuals().error_fg_color, format!("Save failed: {error}"));
    }
    let validation = editor.validation();
    if validation.errors.is_empty() && model.path().is_none() {
        ui.weak("Attach to a service to save this profile. You can still export it.");
    } else if validation.errors.is_empty() {
        ui.colored_label(
            egui::Color32::from_rgb(60, 180, 90),
            "✔ Ready to save. The service checks the complete plan when you save.",
        );
    } else {
        ui.colored_label(ui.visuals().warn_fg_color, "Fix before saving:");
        for problem in validation.errors.iter().take(6) {
            ui.label(format!("• {problem}"));
        }
        if validation.errors.len() > 6 {
            ui.weak(format!("… and {} more", validation.errors.len() - 6));
        }
    }
    for warning in validation.warnings.iter().take(3) {
        ui.colored_label(ui.visuals().warn_fg_color, format!("⚠ {warning}"));
    }
    if validation.warnings.len() > 3 {
        ui.weak(format!(
            "… and {} more file warnings",
            validation.warnings.len() - 3
        ));
    }
    let document = editor.document();
    if editor.export_path.is_empty() {
        editor.export_path = default_profile_export_path(&editor.name);
    }
    ui.horizontal_wrapped(|ui| {
        let ready =
            validation.errors.is_empty() && document.is_ok() && model.path().is_some() && !model.busy() && !editor.saving;
        let save_btn = if ready {
            crate::pages::primary_button("💾 Save")
        } else {
            egui::Button::new("💾 Save")
        };
        if ui.add_enabled(ready, save_btn).clicked()
            && let Ok(document) = &document
        {
            editor.saving = true;
            editor.save_error = None;
            let change = ProfileChange::Save {
                name: editor.name.trim().to_owned(),
                document: document.clone(),
                expected_revision: editor.original.as_ref().map(|(_, revision)| *revision),
            };
            if let Some(files) = &editor.pending_import && files.referenced_by(document) {
                commands.extend(model.save_import(change, files.clone()));
            } else {
                commands.extend(model.change_profile(change));
            }
        }
        if editor.saving {
            ui.spinner();
            ui.weak("Saving and checking plan…");
        }
        if ui
            .add_enabled(!editor.saving, egui::Button::new("Cancel"))
            .clicked()
        {
            close = true;
        }
        ui.separator();
        ui.label("Export");
        ui.add(
            egui::TextEdit::singleline(&mut editor.export_path)
                .hint_text("/path/to/profile.json")
                .desired_width(240.0),
        );
        if ui.button("Browse…").clicked() {
            *browser = Some(Browser::open("export", &editor.export_path));
        }
        if ui
            .add_enabled(
                document.is_ok() && !editor.export_path.trim().is_empty(),
                egui::Button::new("Export to file"),
            )
            .on_hover_text("Writes this profile JSON to a new file (must not exist)")
            .clicked()
            && let Ok(document) = &document
        {
            let path = PathBuf::from(editor.export_path.trim());
            model.notice = match serde_json::to_value(document)
                .map_err(std::io::Error::other)
                .and_then(|value| local::diagnostics::write_new(&path, &value))
            {
                Ok(()) => {
                    if let Some(files) = &editor.pending_import && files.referenced_by(document) {
                        files.keep();
                    }
                    format!("Exported to {}", path.display())
                }
                Err(error) => format!("Export failed: {}: {error}", path.display()),
            };
        }
        ui.separator();
        ui.checkbox(&mut editor.share_include_secrets, "Include secrets")
            .on_hover_text("Off by default (safe public share). Enable only to copy a full provisioning URI containing private keys.");
        if ui
            .add_enabled(document.is_ok(), egui::Button::new("🔗 Copy Share URI"))
            .on_hover_text("Copy l2tunnel://v1/connect?... URI to clipboard for CLI, Desktop GUI, or Android")
            .clicked()
            && let Ok(document) = &document
        {
            let name = editor.name.trim();
            match local::share_uri::ShareProfile::from_profile_document(
                (!name.is_empty()).then_some(name),
                document,
                editor.share_include_secrets,
            )
            .and_then(|share| share.encode())
            {
                Ok(uri) => {
                    ui.ctx().copy_text(uri);
                    model.notice = if editor.share_include_secrets {
                        "Copied full provisioning l2tunnel:// URI (includes secrets!) to clipboard.".into()
                    } else {
                        "Copied public l2tunnel:// share URI (no private keys) to clipboard.".into()
                    };
                }
                Err(error) => model.notice = format!("Share URI failed: {error}"),
            }
        }
    });
    close
}

/// Management "Keys and trusted peers": local generation and the key files a
/// stored profile names (keys stay files; owner decision 2026-11-23).
pub fn keys(ui: &mut egui::Ui, model: &mut Model, state: &mut ProfileState) -> Vec<Command> {
    use l2tunnel_client_core::local::keys::{KeyGeneration, generate};
    let mut commands = Vec::new();
    if let Err(reason) = model.capability(Feature::Keys) {
        ui.weak(format!("Profile key files: {reason}"));
    } else {
        let names: Vec<String> = model
            .profiles()
            .unwrap_or_default()
            .iter()
            .filter(|profile| profile.editable)
            .map(|profile| profile.name.clone())
            .collect();
        if names.is_empty() {
            ui.weak("No stored profiles to inspect.");
        } else {
            if !names.contains(&state.keys_of) {
                state.keys_of = names[0].clone();
            }
            ui.horizontal(|ui| {
                ui.label("Key files of profile");
                egui::ComboBox::from_id_salt("keys-of")
                    .selected_text(state.keys_of.as_str())
                    .show_ui(ui, |ui| {
                        for name in &names {
                            ui.selectable_value(&mut state.keys_of, name.clone(), name.as_str());
                        }
                    });
                if ui.button("Refresh").clicked() {
                    commands.extend(model.profile_keys(state.keys_of.clone()));
                }
            });
            if model.keys().is_none_or(|(name, _)| *name != state.keys_of) {
                commands.extend(model.profile_keys(state.keys_of.clone()));
            }
            key_table(ui, model, &state.keys_of);
        }
    }
    ui.add_space(8.0);
    egui::CollapsingHeader::new("Generate new key files")
        .id_salt("key-generate-section")
        .show(ui, |ui| {
            ui.weak("Created on this computer; no service needed. The files must not exist yet.");
            let form = &mut state.generate;
            ui.horizontal(|ui| {
                ui.radio_value(&mut form.kind, 0, "member identity (client)");
                ui.radio_value(&mut form.kind, 1, "Noise key pair");
                ui.radio_value(&mut form.kind, 2, "shared secret (32 bytes)");
            });
            egui::Grid::new("key-generate")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label(if form.kind == 2 {
                        "New file"
                    } else {
                        "New private file"
                    });
                    ui.add_sized(
                        [INPUT_WIDTH, 22.0],
                        egui::TextEdit::singleline(&mut form.private)
                            .hint_text("/home/you/.config/l2tunnel/member.der"),
                    );
                    ui.end_row();
                    if form.kind != 2 {
                        ui.label("New public file");
                        ui.add_sized(
                            [INPUT_WIDTH, 22.0],
                            egui::TextEdit::singleline(&mut form.public)
                                .hint_text("/home/you/.config/l2tunnel/member.pub"),
                        );
                        ui.end_row();
                    }
                });
            let private = form.private.trim();
            let public = form.public.trim();
            let ready = !private.is_empty() && (form.kind == 2 || !public.is_empty());
            if ui
                .add_enabled(ready, egui::Button::new("Generate"))
                .clicked()
            {
                let request = match form.kind {
                    0 => KeyGeneration::Member {
                        private: PathBuf::from(private),
                        public: PathBuf::from(public),
                    },
                    1 => KeyGeneration::Noise {
                        private: PathBuf::from(private),
                        public: PathBuf::from(public),
                    },
                    _ => KeyGeneration::Secret {
                        output: PathBuf::from(private),
                    },
                };
                model.notice = match generate(&request) {
                    Ok(Some(key)) => format!("Generated; public key {key}"),
                    Ok(None) => format!("Wrote 32 random bytes to {private}"),
                    Err(error) => format!("Key generation failed: {error}"),
                };
            }
        });
    commands
}

/// Shortened key text; the full value is on hover and copied on click.
fn short(text: &str) -> String {
    if text.chars().count() > 20 {
        format!("{}…", text.chars().take(16).collect::<String>())
    } else {
        text.to_owned()
    }
}

fn key_table(ui: &mut egui::Ui, model: &mut Model, keys_of: &str) {
    let Some((name, keys)) = model.keys().filter(|(name, _)| name == keys_of).cloned() else {
        ui.weak("Loading…");
        return;
    };
    let mut copied = None;
    egui::Grid::new("profile-keys")
        .striped(true)
        .num_columns(4)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for title in ["key", "file", "state", "public key / certificate SHA-256"] {
                ui.strong(title);
            }
            ui.end_row();
            for key in &keys {
                let label = profile_fields::find(&key.option)
                    .map_or(key.option.as_str(), |field| field.label);
                ui.label(label)
                    .on_hover_text(format!("{} — {}", key.option, key.role.text()));
                let file = Path::new(&key.path).file_name().map_or_else(
                    || key.path.clone(),
                    |name| name.to_string_lossy().into_owned(),
                );
                ui.label(file).on_hover_text(key.path.as_str());
                if key.usable {
                    ui.colored_label(egui::Color32::from_rgb(60, 180, 90), "usable");
                } else {
                    ui.colored_label(ui.visuals().error_fg_color, "unusable")
                        .on_hover_text(key.reason.as_deref().unwrap_or_default());
                }
                match &key.public {
                    Some(public) => {
                        let response = ui
                            .add(
                                egui::Label::new(egui::RichText::new(short(public)).monospace())
                                    .sense(egui::Sense::click()),
                            )
                            .on_hover_text(format!("{public}\nclick to copy"));
                        if response.clicked() {
                            copied = Some(public.clone());
                        }
                    }
                    None => {
                        ui.weak("—");
                    }
                }
                ui.end_row();
            }
        });
    if let Some(public) = copied {
        ui.ctx().copy_text(public);
        model.notice = "Public key copied".into();
    }
    if keys.is_empty() {
        ui.weak(format!("{name} names no key files."));
    }
    ui.weak("Trusted peers are the public keys a profile pins (trusted member, peer Noise key).");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_hub_profile_inherits_only_the_config_file() -> Result<(), String> {
        let mut editor = Editor::template();
        editor.name = "branch".into();
        let common = editor.document()?;
        editor.select_role(true, false);
        editor
            .values
            .insert("--config".into(), "branch.json".into());
        let doc = editor.document()?;
        assert_eq!(doc.role, ProfileRole::HubConnect);
        assert_eq!(
            doc.options,
            BTreeMap::from([("--config".into(), "branch.json".into())])
        );
        editor.values.insert("--engine".into(), "packed".into());
        editor
            .values
            .insert("--paired-downlink-carrier".into(), "tcp".into());
        editor.extra.push(("--protection".into(), "auto".into()));
        let client = editor.document()?;
        let loaded = Editor::from_document("branch".into(), client.clone());
        assert_eq!(loaded.extra, editor.extra);
        assert_eq!(loaded.document()?, client);
        editor.select_role(true, true);
        assert!(editor.document().is_err());
        editor
            .values
            .insert("--config".into(), "server.json".into());
        let server = editor.document()?;
        assert_eq!(server.options.len(), 1);
        assert_eq!(server.role, ProfileRole::HubServe);
        editor.select_role(false, false);
        assert_eq!(editor.document()?, common);
        editor.select_role(true, false);
        assert_eq!(editor.document()?, client);
        editor.values.insert("--engine".into(), "invalid".into());
        assert!(editor.document().is_err());
        editor.select_role(true, true);
        assert_eq!(editor.document()?, server);
        Ok(())
    }

    #[test]
    fn editor_documents_are_checked_like_the_service() {
        let mut editor = Editor::template();
        editor.name = "office".into();
        assert!(
            editor
                .validation()
                .errors
                .iter()
                .any(|problem| problem == "Server address is required"),
            "the template names what is missing"
        );
        editor.values.clear();
        editor
            .values
            .insert("--carrier".into(), " quic-like ".into());
        editor.values.insert("--device".into(), String::new());
        editor.extra = vec![(String::new(), String::new())];
        let document = editor.document();
        assert_eq!(
            document.map(|document| document.options.into_iter().collect::<Vec<_>>()),
            Ok(vec![("--carrier".to_owned(), "quic-like".to_owned())])
        );
        editor.extra.push(("--carrier".into(), "tcp".into()));
        assert!(
            editor
                .document()
                .is_err_and(|reason| reason.contains("twice"))
        );
        editor.extra = vec![("--state-dir".into(), "/x".into())];
        assert!(editor.document().is_err());
        editor.extra.clear();
        editor.name = "bad name".into();
        assert!(editor.document().is_err());
    }

    #[test]
    fn documents_split_into_labeled_values_and_other_rows() {
        let mut options = BTreeMap::new();
        options.insert("--carrier".to_owned(), "quic-like".to_owned());
        options.insert("--identity".to_owned(), "/k/member.der".to_owned());
        options.insert("--traffic".to_owned(), "mixed".to_owned());
        let document = ProfileDocument {
            version: PROFILE_VERSION,
            role: ProfileRole::Connect,
            options,
        };
        let mut editor = Editor::from_document("office".into(), document);
        assert_eq!(editor.values.len(), 2);
        assert_eq!(
            editor.extra,
            vec![("--traffic".to_owned(), "mixed".to_owned())]
        );
        // A client-only field is left out of a server document.
        editor.serve = true;
        let options = editor.document().map(|document| document.options);
        assert!(options.is_ok_and(|options| !options.contains_key("--identity")));
        assert_eq!(short("0123456789abcdef0123456789"), "0123456789abcdef…");
        assert_eq!(short("abc"), "abc");
    }

    #[test]
    fn common_import_editor_retains_policy_and_cleans_up_on_cancel()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().canonicalize()?;
        for (carrier, option) in [
            ("raw-packet", "--raw-policy"),
            ("tcp-bundle-4", "--maintained-policy"),
        ] {
            let share = local::share_uri::ShareProfile::decode(&format!(
                "l2tunnel://v1/connect?name=office&peer=192.0.2.3%3A443&cover=tls-like&carrier={carrier}"
            ))?;
            let (doc, pending) = share.stage_profile_document(Some(&base))?;
            let policy = Path::new(&doc.options[option]);
            let mut editor = Editor::from_document("office".into(), doc.clone());
            editor.pending_import = pending;
            assert_eq!(editor.document()?, doc);
            assert!(policy.is_file());
            drop(editor);
            assert!(!policy.exists());
        }
        Ok(())
    }
}
