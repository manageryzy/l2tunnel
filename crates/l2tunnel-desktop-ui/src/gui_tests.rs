//! Headless automated GUI widget & interaction tests for `l2tunnel-desktop-ui`.
//!
//! Renders real `egui` frames with AccessKit enabled (zero X11/Wayland display
//! required) and drives pointer clicks through `egui::RawInput` against
//! [`crate::pages::show`] across every sidebar [`Page`].

use crate::model::{Action, Command, Message, Model, Payload, Query};
use crate::pages::{self, Page, UiState};
use eframe::egui;
use l2tunnel_client_core::local::{
    self, Capability, Feature, OPERATIONS_VERSION, OperationReply, ProfileRole, ProfileSummary,
    Role, ServiceId, ServiceInfo, ServiceStatus,
};
use std::path::PathBuf;

fn base_reply(service: u64) -> OperationReply {
    let mut reply = OperationReply::code(true, "ok", Some(ServiceId(service)));
    reply.version = OPERATIONS_VERSION;
    reply
}

fn online_model(phase: &str, profile: Option<&str>) -> Model {
    let mut model = Model::default();
    let _ = model.attach("/run/l2tunnel-test/api.sock");

    let mut status_reply = base_reply(7);
    status_reply.status = Some(ServiceStatus {
        phase: phase.into(),
        operation: None,
        generation: if phase == "connected" { Some(1) } else { None },
        terminal: None,
        next_request_key: Some(1),
        event_cursor: 1,
        listening: None,
        observation: None,
        profile: profile.map(str::to_owned),
        connected_ms: if phase == "connected" {
            Some(1_250)
        } else {
            None
        },
        terminal_reason: None,
        recovery: None,
    });
    let _ = model.handle(Message::Status {
        attach: 1,
        start_follower: true,
        result: Ok(Box::new(status_reply)),
    });

    let mut info_reply = base_reply(7);
    info_reply.info = Some(ServiceInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        role: Role::Client,
        api: OPERATIONS_VERSION,
        uptime_ms: 5_000,
        capabilities: [
            Feature::Lifecycle,
            Feature::Metrics,
            Feature::Catalog,
            Feature::Devices,
            Feature::Routes,
            Feature::Socks5,
            Feature::Sessions,
            Feature::Profiles,
            Feature::Keys,
            Feature::Meters,
            Feature::Stop,
            Feature::Tests,
        ]
        .into_iter()
        .map(Capability::available)
        .collect(),
    });
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Info,
        result: Ok(Box::new(info_reply)),
    });

    let mut profiles_reply = base_reply(7);
    profiles_reply.profiles = Some(vec![
        ProfileSummary {
            name: "office".into(),
            revision: 1,
            version: 1,
            role: Some(ProfileRole::Connect),
            summary: "quic-like · device l2t0 · 198.51.100.10:24440".into(),
            device: Some("l2t0".into()),
            default: true,
            editable: true,
        },
        ProfileSummary {
            name: "backup".into(),
            revision: 1,
            version: 1,
            role: Some(ProfileRole::Connect),
            summary: "tcp · device l2t0 · 198.51.100.11:443".into(),
            device: Some("l2t0".into()),
            default: false,
            editable: true,
        },
    ]);
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Profiles,
        result: Ok(Box::new(profiles_reply)),
    });

    model
}

struct HeadlessHarness {
    ctx: egui::Context,
    time: f64,
}

impl HeadlessHarness {
    fn new() -> Self {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        Self { ctx, time: 0.0 }
    }

    fn base_input(&mut self) -> egui::RawInput {
        self.time += 0.05;
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 2000.0),
            )),
            time: Some(self.time),
            ..egui::RawInput::default()
        }
    }

    fn frame(
        &mut self,
        input: egui::RawInput,
        model: &mut Model,
        state: &mut UiState,
        page: Page,
    ) -> (egui::FullOutput, Vec<Command>) {
        let mut emitted = Vec::new();
        let output = self.ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        emitted = pages::show(ui, model, state, page);
                    });
            });
        });
        (output, emitted)
    }

    fn render(
        &mut self,
        model: &mut Model,
        state: &mut UiState,
        page: Page,
    ) -> (egui::FullOutput, Vec<Command>) {
        let input = self.base_input();
        self.frame(input, model, state, page)
    }

    fn find_node_center(output: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
        let update = output.platform_output.accesskit_update.as_ref()?;
        let mut best: Option<(f64, f64, egui::Pos2)> = None;
        for (_id, node) in &update.nodes {
            if node.label() == Some(label)
                && let Some(bounds) = node.bounds()
            {
                let x = ((bounds.x0 + bounds.x1) * 0.5) as f32;
                let y = ((bounds.y0 + bounds.y1) * 0.5) as f32;
                let replace = match best {
                    None => true,
                    Some((by, bx, _)) => {
                        bounds.y0 < by - 0.5 || ((bounds.y0 - by).abs() <= 0.5 && bounds.x0 < bx)
                    }
                };
                if replace {
                    best = Some((bounds.y0, bounds.x0, egui::pos2(x, y)));
                }
            }
        }
        best.map(|(_, _, pos)| pos)
    }

    fn has_text(output: &egui::FullOutput, needle: &str) -> bool {
        let Some(update) = output.platform_output.accesskit_update.as_ref() else {
            return false;
        };
        update.nodes.iter().any(|(_id, node)| {
            node.label().is_some_and(|l| l.contains(needle))
                || node.value().is_some_and(|v| v.contains(needle))
        })
    }

    fn click_button(
        &mut self,
        label: &str,
        model: &mut Model,
        state: &mut UiState,
        page: Page,
    ) -> Result<Vec<Command>, String> {
        // Warm up layout so AccessKit bounds match painted positions.
        let (out, _) = self.render(model, state, page);
        let pos = Self::find_node_center(&out, label)
            .ok_or_else(|| format!("button '{label}' not found in AccessKit tree"))?;

        let mut press = self.base_input();
        press.events.push(egui::Event::PointerMoved(pos));
        press.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        let (_, mut commands) = self.frame(press, model, state, page);

        let mut release = self.base_input();
        release.events.push(egui::Event::PointerMoved(pos));
        release.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        let (_, release_cmds) = self.frame(release, model, state, page);
        commands.extend(release_cmds);
        Ok(commands)
    }
}

#[test]
fn all_eight_pages_render_headlessly_across_offline_disconnected_and_active_states() {
    let mut harness = HeadlessHarness::new();

    // 1) Offline model renders every page with the service-start panel without panicking.
    let mut offline = Model::default();
    let mut offline_ui = UiState::default();
    for page in Page::ALL {
        let (out, _) = harness.render(&mut offline, &mut offline_ui, page);
        assert!(
            !out.shapes.is_empty(),
            "offline page {:?} produced no shapes",
            page
        );
        assert!(
            HeadlessHarness::has_text(&out, page.title()),
            "offline page {:?} missing heading '{}'",
            page,
            page.title()
        );
    }

    // 2) Attached disconnected & connected models render all 8 pages cleanly across 2 frames each.
    for (phase, profile) in [("disconnected", None), ("connected", Some("office"))] {
        let mut model = online_model(phase, profile);
        let mut ui_state = UiState::default();
        for page in Page::ALL {
            let _ = pages::opened(&mut model, page);
            let (out1, _) = harness.render(&mut model, &mut ui_state, page);
            let (out2, _) = harness.render(&mut model, &mut ui_state, page);
            assert!(!out1.shapes.is_empty());
            assert!(!out2.shapes.is_empty());
            assert!(
                HeadlessHarness::has_text(&out2, page.title()),
                "page {:?} in phase {phase} missing heading '{}'",
                page,
                page.title()
            );
        }
    }
}

#[test]
fn overview_connect_and_profile_switch_buttons_emit_real_commands_on_click() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();

    // Disconnected with ready default profile -> clicking "▶ Connect" emits ProfileConnect(office, replace=false).
    let mut idle_model = online_model("disconnected", None);
    let mut ui_state = UiState::default();
    let connect_cmds =
        harness.click_button("▶ Connect", &mut idle_model, &mut ui_state, Page::Overview)?;
    assert!(
        connect_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::ProfileConnect,
                payload: Some(Payload::ProfileConnect {
                    name,
                    replace: false,
                }),
                ..
            } if name == "office"
        )),
        "expected ProfileConnect(office, replace=false), got {connect_cmds:?}"
    );

    // Connected on "office" with second profile "backup" -> clicking "Use this profile" emits ProfileConnect(backup, replace=true).
    let mut active_model = online_model("connected", Some("office"));
    let mut active_ui = UiState::default();
    let switch_cmds = harness.click_button(
        "Use this profile",
        &mut active_model,
        &mut active_ui,
        Page::Overview,
    )?;
    assert!(
        switch_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::ProfileConnect,
                payload: Some(Payload::ProfileConnect {
                    name,
                    replace: true,
                }),
                ..
            } if name == "backup"
        )),
        "expected ProfileConnect(backup, replace=true), got {switch_cmds:?}"
    );
    Ok(())
}

#[test]
fn management_import_uri_click_handles_common_hub_and_malformed_uris() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("idle", None);
    let mut ui_state = UiState::default();

    // 1) Malformed Share URI surfaces an explicit notice error without panicking.
    ui_state.profiles.share_uri_input = "l2tunnel://v1/hub-connect?broken=1".into();
    let _ = harness.click_button("Import URI", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        model.notice.contains("invalid")
            || model.notice.contains("failed")
            || model.notice.contains("Invalid"),
        "expected error notice for malformed URI, got: {}",
        model.notice
    );

    // 2) Valid Common Share URI populates the profile editor cleanly on click.
    let common = local::share_uri::ShareProfile {
        name: Some("gui-test-common".into()),
        layer: None,
        carrier: None,
        peer: "198.51.100.10:24440".into(),
        cover: "quic-like".into(),
        noise: "ik".into(),
        peer_pub: Some([0x11; 32]),
        sni: None,
        server_name: None,
        server_pin: None,
        ca_der: None,
        client_bind: None,
        tun_mtu: 1500,
        path_mtu: 1500,
        handshake_seconds: 30,
        tun: None,
        routes: Vec::new(),
        dns: Vec::new(),
        tune_repair: None,
        tune_device_mtu: None,
        tune_path_mtu: None,
        secrets: local::share_uri::ShareSecrets::default(),
    };
    let encoded_common = common
        .encode()
        .map_err(|e| format!("encode common share URI: {e}"))?;
    ui_state.profiles.share_uri_input = encoded_common;
    let _ = harness.click_button("Import URI", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        ui_state.profiles.editor.is_some(),
        "Common Share URI click must open the profile editor; notice={}",
        model.notice
    );
    assert!(
        ui_state.profiles.share_uri_input.is_empty(),
        "share_uri_input must clear after successful import"
    );

    // 3) Valid Hub v2 Share URI decodes and materializes without crashing.
    let hub_name = "gui-test-hub-ephemeral";
    let hub = local::share_uri::HubShareProfile {
        name: Some(hub_name.into()),
        layer: "tun".into(),
        carrier: "quic-like".into(),
        remote: "198.51.100.10:4433".into(),
        noise: "ik".into(),
        server_pub: [0x22; 32],
        device: None,
        sni: None,
        server_name: None,
        server_pin: None,
        ca_der: None,
        handshake_seconds: 15,
        tun: None,
        routes: Vec::new(),
        dns: Vec::new(),
        engine: None,
        fec: None,
        compression: None,
        device_mtu: None,
        path_mtu: None,
        quic_datagram: None,
        quic_cc: None,
        obfs_key: None,
        https_authority: None,
        https_path: None,
        tls_fragment_hello: None,
        quic_disguise: None,
        quic_wire_defense: None,
        quic_prefer_low_sport: None,
        tcp_raw_capsule: None,
        secrets: local::share_uri::HubShareSecrets::default(),
    };
    let encoded_hub = hub
        .encode()
        .map_err(|e| format!("encode hub share URI: {e}"))?;
    ui_state.profiles.editor = None;
    ui_state.profiles.share_uri_input = encoded_hub;
    let _ = harness.click_button("Import URI", &mut model, &mut ui_state, Page::Management)?;
    let hub_notice = model.notice.clone();

    // Clean up materialized ephemeral hub test directory under HOME if created.
    if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        let dir = PathBuf::from(home)
            .join(".local/share/l2tunnel/hub-clients")
            .join(hub_name);
        let _ = std::fs::remove_dir_all(dir);
    }

    assert!(
        hub_notice.contains("hub") || hub_notice.contains("Hub"),
        "Hub Share URI click must report hub client import in notice, got: {hub_notice}"
    );
    assert!(
        ui_state.profiles.share_uri_input.is_empty(),
        "share_uri_input must clear after successful hub import"
    );
    assert!(
        ui_state
            .profiles
            .editor
            .as_ref()
            .is_some_and(|e| e.hub && !e.serve && e.name == hub_name),
        "Hub Share URI import must open directly in the Desktop GUI profile editor"
    );
    Ok(())
}

#[test]
fn overview_pending_cancel_failed_reconnect_and_empty_create_profile_clicks() -> Result<(), String>
{
    let mut harness = HeadlessHarness::new();

    // 1) Pending operation -> clicking "Cancel" emits Action::Cancel.
    let mut pending_model = online_model("connecting", Some("office"));
    let mut pending_reply = base_reply(7);
    pending_reply.status = Some(ServiceStatus {
        phase: "connecting".into(),
        operation: Some(9),
        generation: None,
        terminal: None,
        next_request_key: Some(2),
        event_cursor: 2,
        listening: None,
        observation: None,
        profile: Some("office".into()),
        connected_ms: None,
        terminal_reason: None,
        recovery: None,
    });
    let _ = pending_model.handle(Message::Status {
        attach: 1,
        start_follower: false,
        result: Ok(Box::new(pending_reply)),
    });
    let mut ui_state = UiState::default();
    let cancel_cmds =
        harness.click_button("Cancel", &mut pending_model, &mut ui_state, Page::Overview)?;
    assert!(
        cancel_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Cancel,
                operation: Some(9),
                ..
            }
        )),
        "expected Action::Cancel for operation 9, got {cancel_cmds:?}"
    );

    // 2) Failed phase with empty profiles -> clicking "Reconnect" emits Action::Reconnect,
    //    and clicking "➕ Create a profile" navigates to Management + opens editor.
    let mut empty_failed = online_model("failed", None);
    let mut empty_profiles = base_reply(7);
    empty_profiles.profiles = Some(Vec::new());
    let _ = empty_failed.handle(Message::Query {
        attach: 1,
        query: Query::Profiles,
        result: Ok(Box::new(empty_profiles)),
    });
    let mut fail_ui = UiState::default();
    let reconn_cmds =
        harness.click_button("Reconnect", &mut empty_failed, &mut fail_ui, Page::Overview)?;
    assert!(
        reconn_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Reconnect,
                ..
            }
        )),
        "expected Action::Reconnect, got {reconn_cmds:?}"
    );

    let mut create_ui = UiState::default();
    let mut empty_idle = online_model("disconnected", None);
    let mut empty_profiles2 = base_reply(7);
    empty_profiles2.profiles = Some(Vec::new());
    let _ = empty_idle.handle(Message::Query {
        attach: 1,
        query: Query::Profiles,
        result: Ok(Box::new(empty_profiles2)),
    });
    let _ = harness.click_button(
        "➕ Create a profile",
        &mut empty_idle,
        &mut create_ui,
        Page::Overview,
    )?;
    assert_eq!(create_ui.goto, Some(Page::Management));
    assert!(create_ui.profiles.editor.is_some());
    Ok(())
}

#[test]
fn connection_tunnel_test_ping_speed_and_cancel_clicks() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));
    let mut ui_state = UiState::default();

    // Start ping test via real button click.
    let ping_cmds =
        harness.click_button("▶ Start ping", &mut model, &mut ui_state, Page::Connection)?;
    assert!(
        ping_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::TestStart(_),
                ..
            }
        )),
        "expected Query::TestStart(ping), got {ping_cmds:?}"
    );

    // Fresh connected model -> start speed test via real button click.
    let mut model2 = online_model("connected", Some("office"));
    let mut ui_state2 = UiState::default();
    let speed_cmds = harness.click_button(
        "▶ Start speed test",
        &mut model2,
        &mut ui_state2,
        Page::Connection,
    )?;
    assert!(
        speed_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::TestStart(_),
                ..
            }
        )),
        "expected Query::TestStart(speed), got {speed_cmds:?}"
    );

    // Inject a running test state -> clicking "Cancel" emits Query::TestCancel(77).
    let mut running_reply = base_reply(7);
    running_reply.test = Some(Box::new(local::tunnel_test::TestReply {
        test: Some(local::tunnel_test::TestState {
            id: 77,
            kind: "speed".into(),
            direction: Some(local::tunnel_test::Direction::Download),
            streams: Some(4),
            duration_ms: Some(10_000),
            state: local::tunnel_test::TestPhase::Running,
            elapsed_ms: 500,
            bytes: 65_536,
            bits_per_second: 1_048_576,
            samples: vec![1_048_576],
            ping: None,
            error: None,
        }),
    }));
    let _ = model2.handle(Message::Query {
        attach: 1,
        query: Query::TestGet,
        result: Ok(Box::new(running_reply)),
    });
    let cancel_cmds =
        harness.click_button("Cancel", &mut model2, &mut ui_state2, Page::Connection)?;
    assert!(
        cancel_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::TestCancel(77),
                ..
            }
        )),
        "expected Query::TestCancel(77), got {cancel_cmds:?}"
    );
    Ok(())
}

#[test]
fn management_profile_crud_new_edit_check_two_click_delete_and_wizard() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("disconnected", None);
    let mut ui_state = UiState::default();

    // 1) "➕ New profile" opens editor.
    let _ = harness.click_button(
        "➕ New profile",
        &mut model,
        &mut ui_state,
        Page::Management,
    )?;
    assert!(ui_state.profiles.editor.is_some());
    ui_state.profiles.editor = None;

    // 2) "Edit" on topmost profile ("office") emits Query::Profile("office").
    let edit_cmds = harness.click_button("Edit", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        edit_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::Profile(name),
                ..
            } if name == "office"
        )),
        "expected Query::Profile(office), got {edit_cmds:?}"
    );

    // 3) "Check" emits Query::Check("office").
    let check_cmds = harness.click_button("Check", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        check_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::Check(name),
                ..
            } if name == "office"
        )),
        "expected Query::Check(office), got {check_cmds:?}"
    );

    // 4) Two-click delete confirmation: first click arms confirm, second click emits Delete.
    let arm_cmds = harness.click_button("Delete", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        arm_cmds.is_empty(),
        "first Delete click must only arm confirmation"
    );
    assert_eq!(ui_state.profiles.confirm.as_deref(), Some("office"));
    let del_cmds = harness.click_button(
        "Confirm delete",
        &mut model,
        &mut ui_state,
        Page::Management,
    )?;
    assert!(
        del_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Profile,
                payload: Some(Payload::Profile(local::ProfileChange::Delete { name, .. })),
                ..
            } if name == "office"
        )),
        "expected ProfileChange::Delete(office), got {del_cmds:?}"
    );

    // 5) "✨ Quick Setup Wizard…" opens wizard modal and windows() renders it cleanly.
    let _ = harness.click_button(
        "✨ Quick Setup Wizard…",
        &mut model,
        &mut ui_state,
        Page::Management,
    )?;
    assert!(ui_state.profiles.wizard.open);
    let input = harness.base_input();
    let out = harness.ctx.run_ui(input, |ui| {
        let _ = crate::profiles::windows(ui.ctx(), &mut model, &mut ui_state.profiles);
    });
    assert!(!out.shapes.is_empty());
    Ok(())
}

#[test]
fn devices_routes_and_policy_panel_clicks() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("disconnected", None);
    let mut ui_state = UiState::default();

    // 1) Devices page: Refresh + Create device.
    let dev_refresh = harness.click_button("Refresh", &mut model, &mut ui_state, Page::Devices)?;
    assert!(
        dev_refresh.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::Devices,
                ..
            }
        )),
        "expected Query::Devices, got {dev_refresh:?}"
    );
    ui_state.device.name = "l2t9".into();
    let dev_create = harness.click_button("Create", &mut model, &mut ui_state, Page::Devices)?;
    assert!(
        dev_create.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Device,
                ..
            }
        )),
        "expected Action::Device, got {dev_create:?}"
    );

    // 2) Routes page (when connected with an owned tunnel device): Add route + Policy panel Add rule.
    let mut route_model = online_model("connected", Some("office"));
    let mut dev_reply = base_reply(7);
    dev_reply.devices = Some(vec![local::DeviceState {
        name: "l2t0".into(),
        layer: Some(local::DeviceLayer::Tun),
        mtu: Some(1400),
        up: true,
        addresses: vec!["10.77.0.2/24".into()],
        owned: true,
    }]);
    let _ = route_model.handle(Message::Query {
        attach: 1,
        query: Query::Devices,
        result: Ok(Box::new(dev_reply)),
    });
    let mut route_ui = UiState::default();
    route_ui.route.destination = "10.99.0.0/24".into();
    route_ui.route.device = "l2t0".into();
    let add_route = harness.click_button("Add", &mut route_model, &mut route_ui, Page::Routes)?;
    assert!(
        add_route.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Route,
                ..
            }
        )),
        "expected Action::Route, got {add_route:?}"
    );

    route_ui.policy.new_matcher = "10.88.0.0/16".into();
    let before_rules = route_ui.policy.policy.rules.len();
    let _ = harness.click_button("Add rule", &mut route_model, &mut route_ui, Page::Routes)?;
    assert_eq!(route_ui.policy.policy.rules.len(), before_rules + 1);
    Ok(())
}

#[test]
fn statistics_can_read_local_meters_without_topology_metrics() -> Result<(), String> {
    let mut model = online_model("connected", Some("office"));
    let mut state = UiState {
        meters_side: local::MeterSide::Remote,
        ..UiState::default()
    };
    let mut status = model.status().cloned().ok_or("service status")?;
    status.observation = Some(
        crate::fixture::snapshot(1, [0x42; 32], Some(1))
            .map_err(|e| format!("fixture snapshot: {e}"))?,
    );
    let mut common = base_reply(7);
    common.status = Some(status);
    let _ = model.handle(Message::Status {
        attach: 1,
        start_follower: false,
        result: Ok(Box::new(common)),
    });
    assert_eq!(state.meter_target(&model), local::MeterSide::Remote);
    let mut info = model.info().cloned().ok_or("service info")?;
    info.capabilities
        .retain(|cap| cap.feature != Feature::Metrics);
    let mut reply = base_reply(7);
    reply.info = Some(info);
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Info,
        result: Ok(Box::new(reply)),
    });
    assert_eq!(pages::unavailable(&model, Page::Statistics), None);
    assert_eq!(state.meter_target(&model), local::MeterSide::Local);
    let mut harness = HeadlessHarness::new();
    let commands = harness.click_button(
        "CSR meters (flow control, runtime, MUX)",
        &mut model,
        &mut state,
        Page::Statistics,
    )?;
    assert_eq!(state.meters_side, local::MeterSide::Local);
    assert!(commands.iter().any(|c| matches!(
        c,
        Command::Query {
            query: Query::Meters {
                side: local::MeterSide::Local,
                ..
            },
            ..
        }
    )));
    Ok(())
}

#[test]
fn socks5_panel_refresh_apply_and_statistics_meters_and_export_clicks() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));
    let mut ui_state = UiState::default();

    // 1) SOCKS5 page: load state, click Refresh, enable + click Apply.
    let mut socks_reply = base_reply(7);
    socks_reply.socks = Some(Box::new(local::SocksStatus {
        proxy_active: true,
        settings: local::SocksSettings::default(),
        listening: None,
        active_flows: 0,
        total_flows: 0,
        rejected_clients: 0,
        failed_connects: 0,
        last_error: None,
    }));
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::SocksGet,
        result: Ok(Box::new(socks_reply.clone())),
    });
    let socks_refresh = harness.click_button("Refresh", &mut model, &mut ui_state, Page::Socks5)?;
    assert!(
        socks_refresh.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::SocksGet,
                ..
            }
        )),
        "expected Query::SocksGet, got {socks_refresh:?}"
    );

    ui_state.socks.dirty = true;
    ui_state.socks.enabled = true;
    ui_state.socks.listen_host = "127.0.0.1".into();
    ui_state.socks.listen_port = "1089".into();
    ui_state.socks.allowed_clients = "127.0.0.1/32".into();
    ui_state.socks.max_flows = "128".into();
    let socks_apply = harness.click_button("Apply", &mut model, &mut ui_state, Page::Socks5)?;
    let applied = socks_apply
        .into_iter()
        .find_map(|command| match command {
            Command::Query {
                query: Query::SocksSet(settings),
                ..
            } => Some(settings),
            _ => None,
        })
        .ok_or("missing SOCKS5 apply command")?;
    assert!(applied.enabled);
    assert_eq!(applied.listen_port, 1089);
    let mut refused = base_reply(7);
    refused.ok = false;
    refused.code = "bind_failed".into();
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::SocksSet(applied),
        result: Ok(Box::new(refused)),
    });
    // The outstanding status refresh can finish after the failed write.
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::SocksGet,
        result: Ok(Box::new(socks_reply)),
    });
    let (out, _) = harness.render(&mut model, &mut ui_state, Page::Socks5);
    assert!(HeadlessHarness::has_text(&out, "could not bind"));
    assert!(ui_state.socks.dirty);
    assert_eq!(ui_state.socks.listen_port, "1089");
    let _ = harness.click_button("Reset", &mut model, &mut ui_state, Page::Socks5)?;
    assert!(!ui_state.socks.dirty);
    assert_eq!(ui_state.socks.listen_port, "1080");
    assert!(model.socks_error().is_none());

    // 2) Statistics page: with metrics loaded, expanding CSR Meters collapsing header triggers Query::Meters.
    let mut stats_model = online_model("connected", Some("office"));
    let mut metrics_reply = base_reply(7);
    metrics_reply.metrics = Some(Box::new(local::Metrics {
        generation: 1,
        sampled_ms: 1_000,
        carrier: "udp".into(),
        runtime_micros: Some(1_000_000),
        wire: Some(local::WireCounters {
            sent_bytes: 12_345,
            accepted_bytes: 67_890,
            sent_packets: 100,
            received_packets: 200,
            ..local::WireCounters::default()
        }),
        device: None,
        selected_send_rate: None,
        selected_receive_rate: None,
        send_channels: None,
        receive_channels: None,
        rtt_micros: Some(12_000),
        lanes: Vec::new(),
        channels: Vec::new(),
        flows: Vec::new(),
        unreported: Vec::new(),
    }));
    let _ = stats_model.handle(Message::Query {
        attach: 1,
        query: Query::Metrics,
        result: Ok(Box::new(metrics_reply)),
    });
    let mut stats_ui = UiState::default();
    let meters_cmds = harness.click_button(
        "CSR meters (flow control, runtime, MUX)",
        &mut stats_model,
        &mut stats_ui,
        Page::Statistics,
    )?;
    assert!(
        meters_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::Meters { .. },
                ..
            }
        )),
        "expected Query::Meters when expanding CSR meters section, got {meters_cmds:?}"
    );

    // 3) Events page: Export click emits Command::Export and log filter narrows rendered lines.
    let mut exp_model = online_model("connected", Some("office"));
    exp_model.log.push_back("session connected via udp".into());
    exp_model.log.push_back("mtu probe finished".into());
    let mut exp_ui = UiState {
        export: "/tmp/l2tunnel-gui-test-diag.json".into(),
        filter: "mtu".into(),
        ..UiState::default()
    };
    let (ev_out, _) = harness.render(&mut exp_model, &mut exp_ui, Page::Events);
    assert!(HeadlessHarness::has_text(&ev_out, "mtu probe finished"));
    assert!(!HeadlessHarness::has_text(
        &ev_out,
        "session connected via udp"
    ));
    let exp_cmds = harness.click_button("Export", &mut exp_model, &mut exp_ui, Page::Events)?;
    assert!(
        exp_cmds.iter().any(|c| matches!(
            c,
            Command::Export { destination, include_addresses: false, .. }
                if destination == std::path::Path::new("/tmp/l2tunnel-gui-test-diag.json")
        )),
        "expected Command::Export, got {exp_cmds:?}"
    );
    Ok(())
}

fn observe(model: &mut Model, snapshot: local::Snapshot) -> Result<(), String> {
    let mut status = model.status().cloned().ok_or("missing status")?;
    status.observation = Some(snapshot);
    let mut reply = base_reply(7);
    reply.status = Some(status);
    let _ = model.handle(Message::Status {
        attach: 1,
        start_follower: false,
        result: Ok(Box::new(reply)),
    });
    Ok(())
}

fn hub_snapshot(role: &str) -> Result<local::Snapshot, String> {
    let mut snap = crate::fixture::snapshot(1, [0x42; 32], Some(1))
        .map_err(|e| format!("fixture snapshot: {e}"))?;
    snap.common = None;
    snap.hub = Some(
        serde_json::from_value(serde_json::json!({
            "role": role, "carrier": "udp", "layer": "tun", "local": "tun0", "peer": "office",
            "record_epoch": 1, "fec": "off", "device_mtu": 1500, "path_mtu": 1400,
            "rate_budget_bps": 100_000_000, "receive_rate_budget_bps": 60_345_680
        }))
        .map_err(|e| e.to_string())?,
    );
    Ok(snap)
}

#[test]
fn hub_listener_status_keeps_peer_settings_out_of_overview() -> Result<(), String> {
    let mut model = online_model("connected", Some("office"));
    let mut harness = HeadlessHarness::new();
    let mut state = UiState::default();
    let mut listener = hub_snapshot("hub-server")?;
    let hub = listener.hub.as_mut().ok_or("missing hub")?;
    hub.active_peers = 1;
    hub.configured_peers = 4;
    hub.outer_connections = Some(2);
    observe(&mut model, listener)?;
    assert_eq!(
        pages::active_protocol_short(&model).as_deref(),
        Some("hub · 1/4 peers")
    );
    let (output, _) = harness.render(&mut model, &mut state, Page::Overview);
    assert!(HeadlessHarness::has_text(&output, "2 active lanes"));
    assert!(!HeadlessHarness::has_text(&output, "MTU 1500/1400"));
    assert!(!HeadlessHarness::has_text(&output, "FEC off"));
    let mut client = hub_snapshot("hub-client")?;
    let hub = client.hub.as_mut().ok_or("missing hub")?;
    hub.carrier = "media-like".into();
    hub.engine = Some("packed".into());
    hub.record_epoch = Some(3);
    observe(&mut model, client.clone())?;
    assert_eq!(
        pages::carrier_text(&model).as_deref(),
        Some("UDP / media-like")
    );
    assert_eq!(model.view().rows[6], "3");
    let (output, _) = harness.render(&mut model, &mut state, Page::Overview);
    assert!(HeadlessHarness::has_text(&output, "MTU 1500/1400"));
    assert!(HeadlessHarness::has_text(&output, "FEC off"));
    let hub = client.hub.as_mut().ok_or("missing hub")?;
    hub.carrier = "quic".into();
    observe(&mut model, client.clone())?;
    assert_eq!(pages::carrier_text(&model).as_deref(), Some("quic"));
    client.hub.as_mut().ok_or("missing hub")?.exit_reason = Some("shutdown".into());
    observe(&mut model, client)?;
    assert_eq!(pages::carrier_text(&model), None);
    assert_eq!(pages::active_protocol_short(&model), None);
    Ok(())
}

#[test]
fn hub_tuning_discards_superseded_reads_and_handles_a_single_alternative() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));
    let server = hub_snapshot("hub-server")?;
    assert_eq!(server.wire_budget_bytes(), None);
    observe(&mut model, server)?;
    assert!(model.refresh_tuning().is_empty());
    let mut snapshot = hub_snapshot("hub-client")?;
    let mut fractional = snapshot.clone();
    fractional
        .hub
        .as_mut()
        .ok_or("missing hub")?
        .rate_budget_bps = 1_000_001;
    assert_eq!(fractional.wire_budget_bytes(), None);
    observe(&mut model, snapshot.clone())?;
    assert_eq!(model.refresh_tuning().len(), 1);
    // MTU changes need not change the Hub generation or record epoch.
    snapshot.hub.as_mut().ok_or("missing hub")?.device_mtu = 4096;
    observe(&mut model, snapshot)?;
    assert!(model.refresh_tuning().is_empty());
    let next = model.handle(Message::Query {
        attach: 1,
        query: Query::Tuning,
        result: Err("obsolete failure".into()),
    });
    assert!(model.tuning_error().is_none());
    assert!(next.iter().any(|cmd| matches!(
        cmd,
        Command::Query {
            query: Query::Tuning,
            ..
        }
    )));
    let current = local::TuningSetting {
        repair: "off".into(),
        device_mtu: 4096,
        path_mtu: 1400,
    };
    let target = local::TuningSetting {
        repair: "1/8".into(),
        ..current.clone()
    };
    let mut reply = base_reply(7);
    reply.tuning = Some(Box::new(local::TuningView {
        live: true,
        current: Some(current),
        repair: vec!["1/8".into()],
        device_mtu: vec![4096],
        path_mtu: vec![1400],
        entries: vec![target.clone()],
        device: None,
    }));
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Tuning,
        result: Ok(Box::new(reply)),
    });
    let mut state = UiState::default();
    let (out, _) = harness.render(&mut model, &mut state, Page::Connection);
    assert!(HeadlessHarness::has_text(&out, "Live carrier"));
    assert!(!HeadlessHarness::has_text(&out, "Protocol catalog"));
    assert!(!HeadlessHarness::has_text(&out, "Connect first"));
    let _ = harness.click_button("Off (ARQ only)", &mut model, &mut state, Page::Connection)?;
    let commands =
        harness.click_button("Apply tuning", &mut model, &mut state, Page::Connection)?;
    assert!(commands.iter().any(|cmd| matches!(cmd,
        Command::Act { action: Action::Tune, payload: Some(Payload::Tune(setting)), .. } if *setting == target
    )));
    observe(&mut model, hub_snapshot("hub-server")?)?;
    assert!(model.tuning().is_none());
    Ok(())
}

#[test]
fn editing_one_rate_preserves_the_other_exactly() -> Result<(), String> {
    let mut snap = crate::fixture::snapshot(1, [0x42; 32], Some(1))
        .map_err(|e| format!("fixture snapshot: {e}"))?;
    let common = snap.common.as_mut().ok_or("missing common")?;
    common.send_rate = Some(12_500_000);
    common.receive_rate = Some(7_543_210);
    for snapshot in [snap, hub_snapshot("hub-client")?] {
        let mut harness = HeadlessHarness::new();
        let mut model = online_model("connected", Some("office"));
        observe(&mut model, snapshot)?;
        let mut state = UiState::default();
        state.tune.session = model.session_key();
        state.tune.upload_mbps = Some(200);
        let commands =
            harness.click_button("Apply budget", &mut model, &mut state, Page::Connection)?;
        assert!(
            commands.iter().any(|c| matches!(
                c,
                Command::Query {
                    query: Query::RateBudgetSet {
                        send_rate: 25_000_000,
                        receive_rate: 7_543_210
                    },
                    ..
                }
            )),
            "unexpected budget {commands:?}"
        );
        assert!(model.rate_budget_busy());
        let _ = model.attach("/run/other/api.sock");
        assert!(!model.rate_budget_busy());
    }
    Ok(())
}

#[test]
fn connection_live_carrier_switch_tuning_speed_budget_and_catalog_hot_switch_clicks()
-> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));

    // Attach a real Common snapshot with send/receive rates so Speed budget & Tuning render.
    let mut snap = crate::fixture::snapshot(1, [0x42; 32], Some(1))
        .map_err(|e| format!("fixture snapshot: {e}"))?;
    if let Some(common) = &mut snap.common {
        common.send_rate = Some(12_500_000); // 100 Mb/s
        common.receive_rate = Some(12_500_000); // 100 Mb/s
        common.catalog_members = 2;
    }
    let mut status_reply = base_reply(7);
    status_reply.status = Some(ServiceStatus {
        phase: "connected".into(),
        operation: None,
        generation: Some(1),
        terminal: None,
        next_request_key: Some(2),
        event_cursor: 2,
        listening: None,
        observation: Some(snap),
        profile: Some("office".into()),
        connected_ms: Some(2_000),
        terminal_reason: None,
        recovery: None,
    });
    let _ = model.handle(Message::Status {
        attach: 1,
        start_follower: false,
        result: Ok(Box::new(status_reply)),
    });

    // Populate live carrier-switch choices (UDP covers available; TCP unavailable with reason).
    let _ = model.refresh_carrier_switch();
    let mut carrier_reply = base_reply(7);
    carrier_reply.carrier_switch = Some(Box::new(local::CarrierSwitchView {
        current_carrier: "udp".into(),
        current_cover: Some("quic-like".into()),
        local: "127.0.0.1:24440".into(),
        peer: "127.0.0.1:24441".into(),
        switches: 0,
        choices: vec![
            local::CarrierChoice {
                id: "quic-like".into(),
                label: "UDP / quic-like".into(),
                available: true,
                reason: None,
            },
            local::CarrierChoice {
                id: "media-like".into(),
                label: "UDP / media-like".into(),
                available: true,
                reason: None,
            },
            local::CarrierChoice {
                id: "tcp".into(),
                label: "TCP / TLS 1.3".into(),
                available: false,
                reason: Some("requires TLS credentials via profile reconnect".into()),
            },
        ],
    }));
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::CarrierSwitchGet,
        result: Ok(Box::new(carrier_reply)),
    });

    // Populate live tuning choices (FEC off / 1/8, device MTU 1500, path MTU 1500 / 1300).
    let _ = model.refresh_tuning();
    let cur_setting = local::TuningSetting {
        repair: "off".into(),
        device_mtu: 1500,
        path_mtu: 1500,
    };
    let fec_setting = local::TuningSetting {
        repair: "1/8".into(),
        device_mtu: 1500,
        path_mtu: 1500,
    };
    let mut tuning_reply = base_reply(7);
    tuning_reply.tuning = Some(Box::new(local::TuningView {
        live: true,
        current: Some(cur_setting.clone()),
        repair: vec!["off".into(), "1/8".into()],
        device_mtu: vec![1500],
        path_mtu: vec![1300, 1500],
        entries: vec![cur_setting, fec_setting.clone()],
        device: None,
    }));
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Tuning,
        result: Ok(Box::new(tuning_reply)),
    });

    // Populate 2-member protocol catalog for hot switch.
    let cfg_a = crate::fixture::configuration(12_500_000).map_err(|e| format!("cfg a: {e}"))?;
    let cfg_b = crate::fixture::configuration(25_000_000).map_err(|e| format!("cfg b: {e}"))?;
    let mut cat_snap =
        crate::fixture::snapshot(1, [0x42; 32], Some(1)).map_err(|e| format!("cat snap: {e}"))?;
    if let Some(common) = &mut cat_snap.common {
        common.catalog_members = 2;
        common.catalog_page = Some(
            l2tunnel_client_core::secure_udp::common_status::CatalogPage {
                total: 2,
                offset: 0,
                next: None,
                configurations: vec![cfg_a, cfg_b.clone()],
            },
        );
    }
    let mut catalog_reply = base_reply(7);
    catalog_reply.observation = Some(cat_snap);
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Catalog {
            generation: 1,
            catalog: [0x42; 32],
            offset: 0,
        },
        result: Ok(Box::new(catalog_reply)),
    });

    let mut ui_state = UiState {
        carrier_target: "media-like".into(),
        ..UiState::default()
    };
    let _ = harness.render(&mut model, &mut ui_state, Page::Connection);
    assert_eq!(
        ui_state.carrier_target, "quic-like",
        "discard the previous session's selection"
    );

    // 1) Carrier switch: select "UDP / media-like" radio -> click "Switch carrier live".
    let _ = harness.click_button(
        "UDP / media-like",
        &mut model,
        &mut ui_state,
        Page::Connection,
    )?;
    let carrier_cmds = harness.click_button(
        "Switch carrier live",
        &mut model,
        &mut ui_state,
        Page::Connection,
    )?;
    assert!(
        carrier_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::CarrierSwitch(target),
                ..
            } if target == "media-like"
        )),
        "expected Query::CarrierSwitch(media-like), got {carrier_cmds:?}"
    );

    // 2) Live tuning: toggle FEC checkbox -> click "Apply tuning".
    let _ = harness.click_button(
        "Off (ARQ only)",
        &mut model,
        &mut ui_state,
        Page::Connection,
    )?;
    let tune_cmds =
        harness.click_button("Apply tuning", &mut model, &mut ui_state, Page::Connection)?;
    assert!(
        tune_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Tune,
                payload: Some(Payload::Tune(setting)),
                ..
            } if setting == &fec_setting
        )),
        "expected Action::Tune(1/8), got {tune_cmds:?}"
    );

    // 3) Speed budget: click "500 sym" preset -> click "Apply budget".
    let _ = harness.click_button("500 sym", &mut model, &mut ui_state, Page::Connection)?;
    let budget_cmds =
        harness.click_button("Apply budget", &mut model, &mut ui_state, Page::Connection)?;
    assert!(
        budget_cmds.iter().any(|c| matches!(
            c,
            Command::Query {
                query: Query::RateBudgetSet {
                    send_rate: 62_500_000,
                    receive_rate: 62_500_000,
                },
                ..
            }
        )),
        "expected Query::RateBudget(500 sym = 62_500_000 B/s), got {budget_cmds:?}"
    );

    // 4) Protocol catalog hot switch: select second catalog entry -> click "Switch protocol".
    let mut model_sw = online_model("connected", Some("office"));
    let mut snap2 = crate::fixture::snapshot(1, [0x42; 32], Some(1))
        .map_err(|e| format!("fixture snapshot 2: {e}"))?;
    if let Some(common) = &mut snap2.common {
        common.catalog_members = 2;
    }
    let mut st2 = base_reply(7);
    st2.status = Some(ServiceStatus {
        phase: "connected".into(),
        operation: None,
        generation: Some(1),
        terminal: None,
        next_request_key: Some(2),
        event_cursor: 2,
        listening: None,
        observation: Some(snap2),
        profile: Some("office".into()),
        connected_ms: Some(2_000),
        terminal_reason: None,
        recovery: None,
    });
    let _ = model_sw.handle(Message::Status {
        attach: 1,
        start_follower: false,
        result: Ok(Box::new(st2)),
    });
    let mut cat_snap2 =
        crate::fixture::snapshot(1, [0x42; 32], Some(1)).map_err(|e| format!("cat snap 2: {e}"))?;
    if let Some(common) = &mut cat_snap2.common {
        common.catalog_members = 2;
        common.catalog_page = Some(
            l2tunnel_client_core::secure_udp::common_status::CatalogPage {
                total: 2,
                offset: 0,
                next: None,
                configurations: vec![
                    crate::fixture::configuration(12_500_000)
                        .map_err(|e| format!("cfg a2: {e}"))?,
                    cfg_b.clone(),
                ],
            },
        );
    }
    let mut cat2 = base_reply(7);
    cat2.observation = Some(cat_snap2);
    let _ = model_sw.handle(Message::Query {
        attach: 1,
        query: Query::Catalog {
            generation: 1,
            catalog: [0x42; 32],
            offset: 0,
        },
        result: Ok(Box::new(cat2)),
    });
    model_sw.select_target(Some(cfg_b));
    let mut ui_sw = UiState::default();
    // Expand the Protocol catalog collapsing header (collapsed by default when Live tuning covers it)
    let _ = harness.click_button(
        "Protocol catalog",
        &mut model_sw,
        &mut ui_sw,
        Page::Connection,
    )?;
    let sw_cmds = harness.click_button(
        "Switch protocol",
        &mut model_sw,
        &mut ui_sw,
        Page::Connection,
    )?;
    assert!(
        sw_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Switch,
                payload: Some(Payload::Switch(_)),
                ..
            }
        )),
        "expected Action::Switch, got {sw_cmds:?}"
    );
    Ok(())
}

#[test]
fn devices_configure_delete_and_routes_default_toggle_and_policy_presets_clicks()
-> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));

    let mut dev_reply = base_reply(7);
    dev_reply.devices = Some(vec![
        local::DeviceState {
            name: "l2t0".into(),
            layer: Some(local::DeviceLayer::Tun),
            mtu: Some(1400),
            up: true,
            addresses: vec!["10.77.0.2/24".into()],
            owned: true,
        },
        local::DeviceState {
            name: "eth0".into(),
            layer: None,
            mtu: Some(1500),
            up: true,
            addresses: vec!["192.0.2.10/24".into()],
            owned: false,
        },
    ]);
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Devices,
        result: Ok(Box::new(dev_reply)),
    });

    // 1) Devices: Configure opens inline edit form, two-click Delete emits DeviceChange::Delete.
    let mut ui_state = UiState::default();
    let _ = harness.click_button("Configure", &mut model, &mut ui_state, Page::Devices)?;
    assert!(
        ui_state.editing.is_some(),
        "Configure button must open inline device editor"
    );
    let _ = harness.click_button("Close", &mut model, &mut ui_state, Page::Devices)?;
    assert!(ui_state.editing.is_none());

    let arm = harness.click_button("Delete", &mut model, &mut ui_state, Page::Devices)?;
    assert!(arm.is_empty(), "first Delete must only arm confirmation");
    let del = harness.click_button("Confirm delete", &mut model, &mut ui_state, Page::Devices)?;
    assert!(
        del.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Device,
                payload: Some(Payload::Device(local::DeviceChange::Delete { name })),
                ..
            } if name == "l2t0"
        )),
        "expected DeviceChange::Delete(l2t0), got {del:?}"
    );

    // 2) Routes: Send all traffic emits RouteChange::Default { enable: true }, Remove emits Remove.
    let mut route_model = online_model("connected", Some("office"));
    let mut dev_reply2 = base_reply(7);
    dev_reply2.devices = Some(vec![local::DeviceState {
        name: "l2t0".into(),
        layer: Some(local::DeviceLayer::Tun),
        mtu: Some(1400),
        up: true,
        addresses: vec!["10.77.0.2/24".into()],
        owned: true,
    }]);
    let _ = route_model.handle(Message::Query {
        attach: 1,
        query: Query::Devices,
        result: Ok(Box::new(dev_reply2)),
    });
    let mut routes_reply = base_reply(7);
    routes_reply.routes = Some(vec![local::RouteState {
        destination: "10.99.0.0/24".into(),
        gateway: None,
        device: Some("l2t0".into()),
        metric: Some(5),
        owned: true,
        purpose: None,
    }]);
    let _ = route_model.handle(Message::Query {
        attach: 1,
        query: Query::Routes,
        result: Ok(Box::new(routes_reply)),
    });

    let mut route_ui = UiState::default();
    let default_on = harness.click_button(
        "Send all traffic",
        &mut route_model,
        &mut route_ui,
        Page::Routes,
    )?;
    assert!(
        default_on.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Route,
                payload: Some(Payload::Route(local::RouteChange::Default {
                    enabled: true,
                    device,
                })),
                ..
            } if device == "l2t0"
        )),
        "expected RouteChange::Default(true, l2t0), got {default_on:?}"
    );

    // Fresh non-busy route model -> two-click Remove -> Confirm remove on owned route.
    let mut rm_model = online_model("connected", Some("office"));
    let mut routes_reply2 = base_reply(7);
    routes_reply2.routes = Some(vec![local::RouteState {
        destination: "10.99.0.0/24".into(),
        gateway: None,
        device: Some("l2t0".into()),
        metric: Some(5),
        owned: true,
        purpose: Some("route".into()),
    }]);
    let _ = rm_model.handle(Message::Query {
        attach: 1,
        query: Query::Routes,
        result: Ok(Box::new(routes_reply2)),
    });
    let mut rm_ui = UiState::default();
    let arm_rm = harness.click_button("Remove", &mut rm_model, &mut rm_ui, Page::Routes)?;
    assert!(arm_rm.is_empty(), "first route Remove must only arm");
    let rm_cmds =
        harness.click_button("Confirm remove", &mut rm_model, &mut rm_ui, Page::Routes)?;
    assert!(
        rm_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Route,
                payload: Some(Payload::Route(local::RouteChange::Remove { destination, .. })),
                ..
            } if destination == "10.99.0.0/24"
        )),
        "expected RouteChange::Remove(10.99.0.0/24), got {rm_cmds:?}"
    );

    // Policy panel: click first catalog preset button and verify panel renders cleanly.
    let first_preset = local::redirect_policy::RedirectPolicy::preset_catalog()[0].0;
    let _ = harness.click_button(first_preset, &mut rm_model, &mut rm_ui, Page::Routes)?;
    let (out, _) = harness.render(&mut rm_model, &mut rm_ui, Page::Routes);
    assert!(HeadlessHarness::has_text(
        &out,
        "Redirect Rules (GeoIP IP Location / ASN / CIDR)"
    ));
    Ok(())
}

fn run_window_frame(
    h: &mut HeadlessHarness,
    input: egui::RawInput,
    m: &mut Model,
    ps: &mut crate::profiles::ProfileState,
) -> (egui::FullOutput, Vec<Command>) {
    let mut emitted = Vec::new();
    let out = h.ctx.run_ui(input, |ui| {
        emitted = crate::profiles::windows(ui.ctx(), m, ps);
    });
    (out, emitted)
}

fn click_in_window(
    h: &mut HeadlessHarness,
    label: &str,
    m: &mut Model,
    ps: &mut crate::profiles::ProfileState,
) -> Result<Vec<Command>, String> {
    // Warm up 2 frames so floating egui::Window finishes auto-sizing before clicking.
    let inp0 = h.base_input();
    let _ = run_window_frame(h, inp0, m, ps);
    let inp = h.base_input();
    let (out, _) = run_window_frame(h, inp, m, ps);
    let pos = HeadlessHarness::find_node_center(&out, label)
        .ok_or_else(|| format!("window button '{label}' not found"))?;
    let mut press = h.base_input();
    press.events.push(egui::Event::PointerMoved(pos));
    press.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let (_, mut cmds) = run_window_frame(h, press, m, ps);
    let mut release = h.base_input();
    release.events.push(egui::Event::PointerMoved(pos));
    release.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let (_, rel_cmds) = run_window_frame(h, release, m, ps);
    cmds.extend(rel_cmds);
    Ok(cmds)
}

#[test]
fn failed_profile_reads_offer_retry_and_cancel() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("disconnected", None);
    let mut ui_state = UiState::default();
    let _ = harness.click_button("Duplicate", &mut model, &mut ui_state, Page::Management)?;
    let mut refused = base_reply(7);
    refused.ok = false;
    refused.code = "missing_profile".into();
    for (result, reason) in [
        (Err("broken pipe".to_owned()), "broken pipe"),
        (Ok(Box::new(refused)), "missing_profile"),
        (Ok(Box::new(base_reply(7))), "did not return"),
    ] {
        let _ = model.handle(Message::Query {
            attach: 1,
            query: Query::Profile("office".into()),
            result,
        });
        let input = harness.base_input();
        let _ = run_window_frame(&mut harness, input, &mut model, &mut ui_state.profiles);
        let input = harness.base_input();
        let (out, _) = run_window_frame(&mut harness, input, &mut model, &mut ui_state.profiles);
        assert!(HeadlessHarness::has_text(&out, reason));
        let retry = click_in_window(&mut harness, "Retry", &mut model, &mut ui_state.profiles)?;
        assert!(retry.iter().any(|cmd| matches!(cmd, Command::Query {query: Query::Profile(name), ..} if name == "office")));
        assert!(model.profile_load_error("office").is_none());
    }
    let mut success = base_reply(7);
    let mut editor = crate::profiles::Editor::template();
    editor.name = "office".into();
    success.profile = Some(local::ProfileEntry {
        name: editor.name.clone(),
        revision: 9,
        document: editor.document()?,
    });
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Profile("office".into()),
        result: Ok(Box::new(success)),
    });
    let input = harness.base_input();
    let _ = run_window_frame(&mut harness, input, &mut model, &mut ui_state.profiles);
    let editor = ui_state
        .profiles
        .editor
        .as_ref()
        .ok_or("missing duplicate")?;
    assert_eq!(editor.name, "office-copy");
    assert!(editor.original.is_none());
    let _ = click_in_window(&mut harness, "Cancel", &mut model, &mut ui_state.profiles)?;
    assert!(ui_state.profiles.editor.is_none());
    Ok(())
}

#[test]
fn management_editor_save_browse_keys_generate_wizard_generate_and_service_stop_clicks()
-> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("disconnected", None);
    let mut ui_state = UiState::default();

    // 1) Two-click Stop service emits Action::Stop.
    let arm_stop =
        harness.click_button("Stop service", &mut model, &mut ui_state, Page::Management)?;
    assert!(
        arm_stop.is_empty(),
        "first Stop service click must only arm"
    );
    let do_stop = harness.click_button(
        "Confirm: disconnect and stop the service",
        &mut model,
        &mut ui_state,
        Page::Management,
    )?;
    assert!(
        do_stop.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Stop,
                ..
            }
        )),
        "expected Action::Stop, got {do_stop:?}"
    );

    // 2) Keys section: expand "Generate new key files", pick 32-byte secret, generate into temp file.
    let mut key_model = online_model("disconnected", None);
    let mut key_ui = UiState::default();
    let tmp_dir = std::env::temp_dir().join(format!(
        "l2t-gui-keys-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp: {e}"))?;
    let secret_path = tmp_dir.join("shared.key");
    let _ = harness.click_button(
        "Generate new key files",
        &mut key_model,
        &mut key_ui,
        Page::Management,
    )?;
    let _ = harness.click_button(
        "shared secret (32 bytes)",
        &mut key_model,
        &mut key_ui,
        Page::Management,
    )?;
    key_ui.profiles.generate.private = secret_path.display().to_string();
    let _ = harness.click_button("Generate", &mut key_model, &mut key_ui, Page::Management)?;
    let secret_bytes = std::fs::read(&secret_path).map_err(|e| format!("read secret: {e}"))?;
    assert_eq!(secret_bytes.len(), 32, "generated secret must be 32 bytes");

    // 3) Quick Setup Wizard modal: offline generation into temp dir -> Load Client Profile into Editor -> Save.
    let wiz_dir = tmp_dir.join("wizard-out");
    key_ui.profiles.wizard.open = true;
    key_ui.profiles.wizard.name = "auto-wiz".into();
    key_ui.profiles.wizard.server = "198.51.100.20:24440".into();
    key_ui.profiles.wizard.output_dir = wiz_dir.display().to_string();
    key_ui.profiles.wizard.live_crawl = false;

    // Render modal window and click "Generate Server Config & Client Link".
    let _ = click_in_window(
        &mut harness,
        "Generate Server Config & Client Link",
        &mut key_model,
        &mut key_ui.profiles,
    )?;
    // Poll background generation thread up to 5 seconds.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while key_ui.profiles.wizard.result.is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
        let inp = harness.base_input();
        let _ = run_window_frame(&mut harness, inp, &mut key_model, &mut key_ui.profiles);
    }
    assert!(
        key_ui.profiles.wizard.result.is_some(),
        "wizard must generate offline bundle; err={:?}",
        key_ui.profiles.wizard.error
    );

    let _ = click_in_window(
        &mut harness,
        "Load Client Profile into Editor",
        &mut key_model,
        &mut key_ui.profiles,
    )?;
    assert!(
        key_ui.profiles.editor.is_some(),
        "Load Client Profile into Editor must open the profile editor"
    );

    // Click "Browse…" inside the profile editor to open the built-in file chooser modal.
    let _ = click_in_window(
        &mut harness,
        "Browse…",
        &mut key_model,
        &mut key_ui.profiles,
    )?;
    assert!(
        key_ui.profiles.browser.is_some(),
        "Browse… must open built-in file chooser"
    );
    key_ui.profiles.browser = None;

    // Click "💾 Save" inside the profile editor -> emits ProfileChange::Save.
    let val_errors = key_ui
        .profiles
        .editor
        .as_ref()
        .map(|e| (e.validation().errors, e.document().err(), e.saving))
        .unwrap_or_default();
    // A prior delete/default reply must not satisfy the editor's new save.
    let _ = key_model.handle(Message::Action {
        attach: 1,
        action: Action::Profile,
        outcome: crate::model::ActionOutcome::Reply(Box::new(base_reply(7))),
    });
    let save_cmds = click_in_window(
        &mut harness,
        "💾 Save",
        &mut key_model,
        &mut key_ui.profiles,
    )?;
    let input = harness.base_input();
    let _ = run_window_frame(&mut harness, input, &mut key_model, &mut key_ui.profiles);
    let saving_after = key_ui.profiles.editor.as_ref().is_some_and(|e| e.saving);
    assert!(saving_after, "must wait for the current save reply");
    assert!(
        save_cmds.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Profile,
                payload: Some(Payload::Profile(local::ProfileChange::Save { name, .. })),
                ..
            } if name == "auto-wiz"
        )),
        "expected ProfileChange::Save(auto-wiz), got {save_cmds:?}; before={val_errors:?}; saving_after={saving_after}; busy={}; notice={}",
        key_model.busy(),
        key_model.notice
    );

    // Changing sockets interrupts confirmation. Keep the draft usable and
    // leave Save disabled while detached.
    let _ = key_model.attach("");
    let input = harness.base_input();
    let (out, _) = run_window_frame(&mut harness, input, &mut key_model, &mut key_ui.profiles);
    assert!(HeadlessHarness::has_text(
        &out,
        "Service changed before confirmation"
    ));
    assert!(HeadlessHarness::has_text(
        &out,
        "Attach to a service to save"
    ));
    let _ = click_in_window(
        &mut harness,
        "💾 Save",
        &mut key_model,
        &mut key_ui.profiles,
    )?;
    let draft = key_ui
        .profiles
        .editor
        .as_ref()
        .ok_or("lost interrupted draft")?;
    assert!(!draft.saving);
    assert_eq!(draft.name, "auto-wiz");

    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}

fn server_model() -> Model {
    let mut model = online_model("connected", Some("srv-main"));

    let mut info_reply = base_reply(7);
    info_reply.info = Some(ServiceInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        role: Role::Server,
        api: OPERATIONS_VERSION,
        uptime_ms: 9_000,
        capabilities: [
            Feature::Lifecycle,
            Feature::Metrics,
            Feature::Profiles,
            Feature::Keys,
            Feature::Sessions,
            Feature::Stop,
        ]
        .into_iter()
        .map(Capability::available)
        .collect(),
    });
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Info,
        result: Ok(Box::new(info_reply)),
    });

    let mut sess_reply = base_reply(7);
    sess_reply.sessions = Some(vec![local::SessionState {
        generation: 1,
        peer: Some("198.51.100.55:44210".into()),
        connected_ms: Some(42_000),
        profile: Some("srv-main".into()),
        member: Some("ed25519:abcd1234".into()),
        sent_bytes: Some(1_048_576),
        received_bytes: Some(2_097_152),
    }]);
    let _ = model.handle(Message::Query {
        attach: 1,
        query: Query::Sessions,
        result: Ok(Box::new(sess_reply)),
    });

    model
}

#[test]
fn hub_sessions_are_read_only_even_for_one_row_with_a_matching_generation() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = server_model();
    let mut state = UiState::default();
    let _ = harness.click_button("Kick session", &mut model, &mut state, Page::Management)?;
    assert!(state.confirm.is_some());
    observe(&mut model, hub_snapshot("hub-server")?)?;
    let (output, _) = harness.render(&mut model, &mut state, Page::Management);
    assert!(state.confirm.is_none());
    assert!(HeadlessHarness::has_text(
        &output,
        "Hub lanes are read-only"
    ));
    assert!(HeadlessHarness::has_text(&output, "198.51.100.55:44210"));
    for label in ["Kick session", "Confirm: end the session", "Revoke member"] {
        assert!(HeadlessHarness::find_node_center(&output, label).is_none());
    }
    assert!(model.act(Action::Kick).is_empty());
    assert!(model.revoke("/keys/new.pub".into()).is_empty());
    assert!(!model.busy());
    Ok(())
}

#[test]
fn server_role_sessions_kick_and_revoke_member_clicks() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = server_model();
    let mut ui_state = UiState::default();
    let arm_kick =
        harness.click_button("Kick session", &mut model, &mut ui_state, Page::Management)?;
    assert!(arm_kick.is_empty());
    let do_kick = harness.click_button(
        "Confirm: end the session",
        &mut model,
        &mut ui_state,
        Page::Management,
    )?;
    assert!(
        do_kick.iter().any(|c| matches!(
            c,
            Command::Act {
                action: Action::Kick,
                ..
            }
        )),
        "expected Action::Kick, got {do_kick:?}"
    );

    // Revoke member on fresh non-busy server model.
    let mut rev_model = server_model();
    let key_path = std::env::temp_dir().join("member-new.pub");
    let mut rev_ui = UiState {
        revoke: key_path.display().to_string(),
        ..UiState::default()
    };
    let arm_rev = harness.click_button(
        "Revoke member",
        &mut rev_model,
        &mut rev_ui,
        Page::Management,
    )?;
    assert!(arm_rev.is_empty());
    let do_rev = harness.click_button(
        "Confirm: revoke the current member",
        &mut rev_model,
        &mut rev_ui,
        Page::Management,
    )?;
    assert!(
        do_rev.iter().any(|c| matches!(
            c,
            Command::Revoke { allow_key, .. }
                if allow_key == &key_path
        )),
        "expected Command::Revoke, got {do_rev:?}"
    );
    Ok(())
}

#[test]
fn app_shell_sidebar_navigation_top_bar_escape_and_update_banner_clicks() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let worker = crate::worker::Worker::start(|| {}).map_err(|e| format!("worker: {e}"))?;
    let mut app = crate::app::App::new(worker, String::new(), Page::Overview);

    // Inject an older-service update banner and armed confirmation to verify Escape & Dismiss.
    app.ui_state_mut().service_update = Some(crate::start::ServiceUpdate {
        reason: "Installed service 0.1.0 is older than GUI".into(),
        install_request: None,
    });
    app.ui_state_mut().confirm = Some("service:stop".into());

    let run_app = |h: &mut HeadlessHarness, input: egui::RawInput, app: &mut crate::app::App| {
        h.ctx.run_ui(input, |ui| {
            app.draw_ui(ui);
        })
    };
    let click_app =
        |h: &mut HeadlessHarness, label: &str, app: &mut crate::app::App| -> Result<(), String> {
            let inp = h.base_input();
            let mut out = run_app(h, inp, app);
            // The operation Cancel above the socket editor is disabled while idle.
            if let Some(tree) = &mut out.platform_output.accesskit_update {
                tree.nodes.retain(|(_, node)| !node.is_disabled());
            }
            let pos = HeadlessHarness::find_node_center(&out, label)
                .ok_or_else(|| format!("app node '{label}' not found"))?;
            let mut press = h.base_input();
            press.events.push(egui::Event::PointerMoved(pos));
            press.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = run_app(h, press, app);
            let mut release = h.base_input();
            release.events.push(egui::Event::PointerMoved(pos));
            release.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = run_app(h, release, app);
            Ok(())
        };

    // 1) Escape clears armed confirmations.
    let escape = egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let mut esc = harness.base_input();
    esc.events.push(escape.clone());
    let _ = run_app(&mut harness, esc, &mut app);
    assert!(app.ui_state_mut().confirm.is_none());

    // 2) Dismiss update banner.
    click_app(&mut harness, "Dismiss", &mut app)?;
    let inp_after = harness.base_input();
    let out = run_app(&mut harness, inp_after, &mut app);
    assert!(!HeadlessHarness::has_text(&out, "Installed service 0.1.0"));

    // 3) Click through every sidebar page button and verify App switches pages cleanly.
    for page in Page::ALL {
        click_app(&mut harness, page.title(), &mut app)?;
        assert_eq!(app.page(), page);
    }

    // 4) Only Attach commits the draft. Cancel and Escape retain the actual target.
    let edit_socket =
        |h: &mut HeadlessHarness, app: &mut crate::app::App, text: &str| -> Result<(), String> {
            click_app(h, "Change service…", app)?;
            let input = h.base_input();
            let out = run_app(h, input, app);
            assert!(HeadlessHarness::has_text(&out, "Attach"));
            h.ctx
                .memory_mut(|memory| memory.request_focus(egui::Id::new("service-socket")));
            let mut input = h.base_input();
            input.events.push(egui::Event::Text(text.to_owned()));
            let _ = run_app(h, input, app);
            Ok(())
        };
    edit_socket(&mut harness, &mut app, "  test-service.sock  ")?;
    assert!(app.model().path().is_none());
    click_app(&mut harness, "Attach", &mut app)?;
    for via_escape in [false, true] {
        edit_socket(&mut harness, &mut app, "-other")?;
        assert_eq!(app.socket_path(), "test-service.sock");
        if via_escape {
            let mut input = harness.base_input();
            input.events.push(escape.clone());
            let _ = run_app(&mut harness, input, &mut app);
        } else {
            click_app(&mut harness, "Cancel", &mut app)?;
        }
        let input = harness.base_input();
        let out = run_app(&mut harness, input, &mut app);
        assert!(HeadlessHarness::has_text(
            &out,
            "Service: test-service.sock"
        ));
        assert!(!HeadlessHarness::has_text(&out, "-other"));
        assert_eq!(
            app.model().path(),
            Some(std::path::Path::new("test-service.sock"))
        );
    }

    // 5) prefill_share_uri jumps to Management and populates the Share URI field.
    app.prefill_share_uri("l2tunnel://v1/connect?peer=198.51.100.1:24440".into());
    assert_eq!(app.page(), Page::Management);
    assert!(app.model().notice.contains("Share URI"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn app_shell_live_worker_unix_socket_round_trip() -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::time::{Duration, Instant};

    let dir = std::env::temp_dir().join(format!(
        "l2t-app-ipc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("mkdir: {e}"))?;
    let sock = dir.join("api.sock");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| format!("tokio: {e}"))?;
    let server = {
        let _guard = rt.enter();
        local::Server::bind(&sock).map_err(|e| format!("bind: {e}"))?
    };
    let (handle, _owner) = l2tunnel_client_core::service::channel();
    let serving = rt.spawn(async move { server.serve_service(handle).await });

    let mut harness = HeadlessHarness::new();
    let worker = crate::worker::Worker::start(|| {}).map_err(|e| format!("worker: {e}"))?;
    let mut app = crate::app::App::new(worker, sock.display().to_string(), Page::Overview);
    assert_eq!(app.socket_path(), sock.display().to_string());

    // Pump App::step_logic + draw_ui until live status arrives over the real Unix socket.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        app.step_logic(&harness.ctx);
        let inp = harness.base_input();
        let _ = harness.ctx.run_ui(inp, |ui| app.draw_ui(ui));
        if app.model().status().is_some() && app.model().info().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        app.model().status().map(|s| s.phase.as_str()),
        Some("disconnected"),
        "App must receive live disconnected status over Unix socket"
    );

    // Click the real top-bar "Connect" button -> real service refuses idle reconnect with state.
    let inp = harness.base_input();
    let out = harness.ctx.run_ui(inp, |ui| app.draw_ui(ui));
    let pos = HeadlessHarness::find_node_center(&out, "Connect")
        .ok_or_else(|| "top-bar Connect button not found".to_owned())?;
    let mut press = harness.base_input();
    press.events.push(egui::Event::PointerMoved(pos));
    press.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = harness.ctx.run_ui(press, |ui| app.draw_ui(ui));
    let mut release = harness.base_input();
    release.events.push(egui::Event::PointerMoved(pos));
    release.events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = harness.ctx.run_ui(release, |ui| app.draw_ui(ui));

    let deadline2 = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline2 {
        app.step_logic(&harness.ctx);
        let inp = harness.base_input();
        let _ = harness.ctx.run_ui(inp, |ui| app.draw_ui(ui));
        if app.model().notice.contains("reconnect refused: state") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(app.model().notice, "reconnect refused: state");

    serving.abort();
    drop(app);
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ux_polish_overview_wizard_shortcut_direct_save_and_events_export_no_refill() -> Result<(), String>
{
    let mut harness = HeadlessHarness::new();

    // 1) Empty-profiles Overview offers direct "✨ Quick Setup Wizard…" shortcut.
    let mut empty_model = online_model("disconnected", None);
    let mut empty_profiles = base_reply(7);
    empty_profiles.profiles = Some(Vec::new());
    let _ = empty_model.handle(Message::Query {
        attach: 1,
        query: Query::Profiles,
        result: Ok(Box::new(empty_profiles)),
    });
    let mut ui_state = UiState::default();
    let _ = harness.click_button(
        "✨ Quick Setup Wizard…",
        &mut empty_model,
        &mut ui_state,
        Page::Overview,
    )?;
    assert!(ui_state.profiles.wizard.open);
    assert_eq!(ui_state.goto, Some(Page::Management));

    // 2) Events export path initializes once and stays empty if manually cleared.
    let mut ev_model = online_model("connected", Some("office"));
    let mut ev_ui = UiState::default();
    let _ = harness.render(&mut ev_model, &mut ev_ui, Page::Events);
    assert!(ev_ui.export_initialized);
    assert!(!ev_ui.export.is_empty());
    ev_ui.export.clear();
    let _ = harness.render(&mut ev_model, &mut ev_ui, Page::Events);
    assert!(
        ev_ui.export.is_empty(),
        "manually clearing export path must not immediately refill"
    );
    Ok(())
}

#[test]
fn unlimited_hub_can_set_first_finite_budget() -> Result<(), String> {
    let mut harness = HeadlessHarness::new();
    let mut model = online_model("connected", Some("office"));
    let mut snapshot = hub_snapshot("hub-client")?;
    let hub = snapshot.hub.as_mut().ok_or("missing hub")?;
    hub.rate_budget_bps = 0;
    hub.receive_rate_budget_bps = 0;
    assert_eq!(snapshot.editable_wire_budget_bytes(), Some((None, None)));
    observe(&mut model, snapshot)?;
    let mut state = UiState::default();
    state.tune.session = model.session_key();
    state.tune.upload_mbps = Some(50);
    let (output, _) = harness.render(&mut model, &mut state, Page::Connection);
    assert!(HeadlessHarness::has_text(
        &output,
        "Enter a finite cap for each unset direction."
    ));
    state.tune.download_mbps = Some(2000);
    let commands =
        harness.click_button("Apply budget", &mut model, &mut state, Page::Connection)?;
    assert!(commands.iter().any(|cmd| matches!(
        cmd,
        Command::Query {
            query: Query::RateBudgetSet {
                send_rate: 6_250_000,
                receive_rate: 250_000_000
            },
            ..
        }
    )));
    Ok(())
}
