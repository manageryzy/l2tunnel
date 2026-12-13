//! Android's v5 compatibility fields stay at the edge of the shared transport.
use super::*;
use local::OperationAction as Action;
use serde_json::{Value, json};
use std::ops::ControlFlow;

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
            "operation_get" | "operation_wait" | "operation_cancel" | "metrics" | "meters_catalog"
            | "status" | "disconnect" | "reconnect" | "carrier_switch_get" | "tuning_get",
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

// Startup is an internal connect. Keep the public ordinal equal to the
// Android lifecycle key without exposing the startup operation for cancel.
fn public_ordinal(value: u64) -> Option<u64> {
    value.checked_sub(1).filter(|value| *value != 0)
}

fn next_key(handle: &service::Handle) -> Option<u64> {
    handle
        .next_key()
        .ok()
        .and_then(|key| public_ordinal(key.value()))
}

pub(super) async fn dispatch(
    telemetry: &HubTelemetry,
    handle: &service::Handle,
    action: Value,
) -> ControlFlow<Value, Value> {
    let mut action = match decode(action) {
        Ok(action) => action,
        Err(error) => return ControlFlow::Continue(code(false, error)),
    };
    let session = telemetry.session();
    let mut event = None;
    let is_status = matches!(action, Action::Status {});
    match &mut action {
        Action::Events {
            after,
            limit,
            service,
            timeout_ms,
        } => {
            return ControlFlow::Continue(if service.is_some_and(|id| id.0 != handle.instance()) {
                code(false, "service_restarted")
            } else if *timeout_ms != 0 {
                code(false, "unsupported")
            } else {
                events(telemetry, *after, *limit)
            });
        }
        Action::Reconnect { request_key: 0 } | Action::Disconnect { request_key: 0 } => {
            return ControlFlow::Continue(code(false, "invalid_key"));
        }
        Action::Disconnect { request_key } => {
            let Some(next) = next_key(handle) else {
                return ControlFlow::Continue(code(false, "not_running"));
            };
            if *request_key != next {
                return ControlFlow::Continue(code(
                    false,
                    if *request_key < next {
                        "conflict"
                    } else {
                        "future_key"
                    },
                ));
            }
            return ControlFlow::Break(code(true, "ok"));
        }
        Action::Reconnect { request_key } => {
            if Some(*request_key) == next_key(handle) {
                event = Some((
                    "reconnect",
                    "reconnect requested via Local API v5".to_owned(),
                ));
            }
            let Some(id) = request_key.checked_add(1) else {
                return ControlFlow::Continue(code(false, "future_key"));
            };
            *request_key = id;
        }
        Action::OperationGet { operation, .. }
        | Action::OperationWait { operation, .. }
        | Action::OperationCancel { operation, .. } => {
            let Some(id) = operation.checked_add(1).filter(|_| *operation > 0) else {
                return ControlFlow::Continue(code(false, "unknown_operation"));
            };
            *operation = id;
        }
        Action::CarrierSwitchGet {} if session.is_none() => {
            return ControlFlow::Continue(
                json!({"version":local::OPERATIONS_VERSION,"ok":true,"code":"ok","carrier_switch":telemetry.carrier_view(None)}),
            );
        }
        Action::TuningGet {} if session.is_none() => {
            return ControlFlow::Continue(
                json!({"version":local::OPERATIONS_VERSION,"ok":true,"code":"ok","tuning":hub_control_tuning_view(None)}),
            );
        }
        Action::CarrierSwitch { target } => {
            event = Some(("carrier_switch", format!("switched UDP cover to {target}")))
        }
        Action::TuningSwitch { .. } => event = Some(("tuning", "applied Hub tuning".to_owned())),
        _ => {}
    }
    let generation_bound = matches!(
        action,
        Action::MetersRead { .. }
            | Action::CarrierSwitch { .. }
            | Action::TuningSwitch { .. }
            | Action::RateBudgetSet { .. }
            | Action::TestStart { .. }
            | Action::TestGet { .. }
            | Action::TestCancel { .. }
    );
    let mut reply = handle
        .operations_request(local::OperationRequest::new(action))
        .await;
    if generation_bound
        && let Some(before) = session.as_ref()
        && !telemetry
            .session()
            .is_some_and(|now| Arc::ptr_eq(&now, before))
    {
        return ControlFlow::Continue(code(false, "session_changed"));
    }
    if reply.ok
        && let Some((kind, detail)) = event
    {
        telemetry.record_event(kind, &detail);
    }
    if let Some(operation) = &mut reply.operation {
        let Some(id) = public_ordinal(operation.id) else {
            return ControlFlow::Continue(code(false, "unknown_operation"));
        };
        operation.id = id;
    }
    if let Some(status) = &mut reply.status {
        status.next_request_key = status.next_request_key.and_then(public_ordinal);
        status.operation = status.operation.and_then(public_ordinal);
        status.event_cursor = telemetry.next_event_seq.load(Ordering::Relaxed);
        if session.is_none() {
            status.observation = None;
            status.generation = None;
            status.connected_ms = None;
            if status.phase == "preparing" {
                status.phase = "authenticating".to_owned();
            }
        }
    }
    if is_status {
        return ControlFlow::Continue(telemetry.status_reply(session.as_deref(), reply));
    }
    ControlFlow::Continue(
        serde_json::to_value(reply).unwrap_or_else(|_| code(false, "internal_error")),
    )
}

pub(super) async fn serve_hub_local_api(
    api: &local::Server,
    telemetry: &HubTelemetry,
    handle: &service::Handle,
) -> io::Result<()> {
    api.serve_v5_extension(|action| dispatch(telemetry, handle, action))
        .await
}
