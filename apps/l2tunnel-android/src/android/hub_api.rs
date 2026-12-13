//! Android's v5 compatibility fields stay at the edge of the shared transport.
use super::*;
use local::{OperationAction as Action, OperationReply as Reply};
use serde_json::{Value, json};
use std::ops::ControlFlow;
use tokio::sync::mpsc;

fn decode(mut action: Value) -> Result<Action, &'static str> {
    let fields = action.as_object_mut().ok_or("invalid_request")?;
    if let Some(alias) = fields.remove("type")
        && fields.entry("command").or_insert(alias.clone()) != &alias
    {
        return Err("invalid_request");
    }
    let invalid = match fields.get("command").and_then(Value::as_str) {
        Some("meters_read") => {
            fields.entry("side").or_insert(json!("local"));
            fields.entry("limit").or_insert(json!(64));
            "invalid_request"
        }
        Some("events") => {
            fields.entry("after").or_insert(json!(0));
            fields.entry("limit").or_insert(json!(local::EVENTS_LIMIT));
            fields.entry("timeout_ms").or_insert(json!(0));
            "invalid_request"
        }
        Some("rate_budget_set") => "invalid_rate",
        Some("carrier_switch") => "invalid_target",
        Some("tuning_switch") => "invalid_setting",
        Some("test_start" | "test_get" | "test_cancel") => "invalid_test",
        Some(
            "metrics" | "meters_catalog" | "status" | "disconnect" | "reconnect"
            | "carrier_switch_get" | "tuning_get",
        ) => "invalid_request",
        _ => return Err("unsupported"),
    };
    serde_json::from_value(action).map_err(|_| invalid)
}

fn code(ok: bool, name: &str) -> Value {
    json!({"version":local::OPERATIONS_VERSION,"ok":ok,"code":name})
}

fn events(telemetry: &HubTelemetry, after: u64, limit: u16) -> Value {
    if !(1..=local::EVENTS_LIMIT).contains(&limit) {
        return code(false, "invalid_limit");
    }
    let log = telemetry
        .events
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sequence = |e: &Value| e["seq"].as_u64().unwrap_or_default();
    let gap = after != 0
        && log
            .first()
            .is_some_and(|e| sequence(e) > after.saturating_add(1));
    let page: Vec<_> = log
        .iter()
        .filter(|e| sequence(e) > after)
        .take(usize::from(limit))
        .collect();
    let next = page.last().map_or(after, |e| sequence(e));
    json!({"version":local::OPERATIONS_VERSION,"ok":true,"code":"ok","events":{"next":next,"gap":gap,"events":page}})
}

async fn dispatch(
    telemetry: &HubTelemetry,
    reconnect: &mpsc::Sender<()>,
    action: Value,
) -> ControlFlow<Value, Value> {
    let action = match decode(action) {
        Ok(action) => action,
        Err(error) => return ControlFlow::Continue(code(false, error)),
    };
    let session = telemetry.session();
    let ctrl = session.as_deref().map(HubClientBackend::control);
    let reply = match action {
        Action::Status {} => {
            return ControlFlow::Continue(telemetry.status_reply(session.as_deref()));
        }
        Action::Events {
            after,
            limit,
            service,
            timeout_ms,
        } => {
            return ControlFlow::Continue(if service.is_some() || timeout_ms != 0 {
                code(false, "unsupported")
            } else {
                events(telemetry, after, limit)
            });
        }
        Action::Reconnect { request_key } | Action::Disconnect { request_key } => {
            // Dispatch runs on the single bounded API owner. There is no await
            // between checking the key and reserving the command slot.
            let previous = telemetry.last_reconnect.load(Ordering::Relaxed);
            if request_key == 0 {
                Reply::code(false, "invalid_key", None)
            } else if request_key <= previous {
                if matches!(action, Action::Reconnect { .. }) {
                    Reply::code(true, "accepted", None)
                } else {
                    Reply::code(false, "conflict", None)
                }
            } else if Some(request_key) != previous.checked_add(1) {
                Reply::code(false, "future_key", None)
            } else if matches!(action, Action::Disconnect { .. }) {
                return ControlFlow::Break(code(true, "ok"));
            } else {
                match reconnect.try_send(()) {
                    Ok(()) => {
                        telemetry
                            .last_reconnect
                            .store(request_key, Ordering::Relaxed);
                        telemetry.record_event("reconnect", "reconnect requested via Local API v5");
                        Reply::code(true, "accepted", None)
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Reply::code(false, "busy", None),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        Reply::code(false, "not_running", None)
                    }
                }
            }
        }
        Action::CarrierSwitchGet {} => Reply {
            carrier_switch: Some(Box::new(telemetry.carrier_view(session.as_deref()))),
            ..Reply::code(true, "ok", None)
        },
        Action::TuningGet {} => Reply {
            tuning: Some(Box::new(hub_control_tuning_view(ctrl))),
            ..Reply::code(true, "ok", None)
        },
        Action::MetersCatalog {
            prefix,
            cursor,
            limit,
        } => match local::MeterCatalogPage::read(&prefix, cursor, limit) {
            Ok(page) => Reply {
                meter_catalog: Some(Box::new(page)),
                ..Reply::code(true, "ok", None)
            },
            Err(error) => Reply::code(false, error, None),
        },
        Action::TestStart { .. } | Action::TestGet { .. } | Action::TestCancel { .. } => {
            match &session {
                Some(live) => live.tests().request(live.control(), action).await,
                None => Reply::code(false, "not_connected", None),
            }
        }
        Action::Metrics {}
        | Action::MetersRead { .. }
        | Action::CarrierSwitch { .. }
        | Action::TuningSwitch { .. }
        | Action::RateBudgetSet { .. } => apply_hub_command(telemetry, session.as_ref(), action)
            .await
            .unwrap_or_else(|error| Reply::code(false, error, None)),
        _ => Reply::code(false, "unsupported", None),
    };
    ControlFlow::Continue(
        serde_json::to_value(reply).unwrap_or_else(|_| code(false, "internal_error")),
    )
}

pub(super) async fn serve_hub_local_api(
    api: &local::Server,
    telemetry: &HubTelemetry,
    reconnect_tx: &mpsc::Sender<()>,
) -> io::Result<()> {
    api.serve_v5_extension(|action| dispatch(telemetry, reconnect_tx, action))
        .await
}
