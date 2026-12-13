//! The monitor, API and tunnel share one owner. No handler or reconnect
//! request survives the owner that admitted it.
use super::*;
use l2tunnel_client_core::hub_config::{HubConnectionPlan, finish_session};
use tokio::sync::mpsc;

pub(super) struct Owner {
    pub(super) api: local::Server,
    pub(super) parent: tokio::net::UnixStream,
    pub(super) telemetry: Arc<HubTelemetry>,
    pub(super) attachment: HubAttachment,
    pub(super) profile: HubClientFileConfig,
    pub(super) plan: HubConnectionPlan,
    pub(super) protector: Option<HubSocketProtector>,
}

// Dropping a future cannot join its tasks. At least stop both the test and
// the session even when another component still holds a control handle.
struct Active<'a>(&'a HubTelemetry, Arc<HubClientBackend>);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.replace_session(None);
        self.1.control().request_shutdown();
    }
}

impl Owner {
    pub(super) async fn run(
        self,
        ready: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let Self {
            api,
            mut parent,
            telemetry,
            mut attachment,
            profile,
            plan,
            protector,
        } = self;
        let (tx, mut commands) = mpsc::channel(1);
        let stop = async {
            let mut byte = [0];
            tokio::select! {
                result = parent.read(&mut byte) => result.map(|_| ()),
                result = serve_hub_local_api(&api, &telemetry, &tx) => result,
            }
        };
        tokio::pin!(stop);

        let mut ready = Some(ready);
        let mut backoff = Duration::from_secs(1);
        loop {
            // Ready tells Android to wipe the staging directory. Reuse its
            // validated policy but authenticate fresh sockets on every attempt.
            let result = tokio::select! {
                biased;
                stopped = &mut stop => return stopped,
                Some(()) = commands.recv() => {
                    backoff = Duration::from_secs(1);
                    continue;
                }
                result = plan.clone().connect_with_socket_protector(protector.clone()) => result,
            };
            let mut client = match result {
                Ok(client) => client,
                Err(error) => {
                    telemetry.record_event("connect_error", &error.to_string());
                    if ready.is_some() {
                        return Err(error);
                    }
                    tokio::select! {
                        biased;
                        stopped = &mut stop => return stopped,
                        Some(()) = commands.recv() => backoff = Duration::from_secs(1),
                        _ = tokio::time::sleep(backoff) => backoff = backoff.saturating_mul(2).min(Duration::from_secs(30)),
                    }
                    continue;
                }
            };
            backoff = Duration::from_secs(1);
            let live = match telemetry.install(client.control(), &profile) {
                Ok(live) => Active(&telemetry, live),
                Err(error) => {
                    client.close().await;
                    return Err(error);
                }
            };
            telemetry.record_event("connected", &format!("connected to {}", profile.remote));
            let notified = if let Some(signal) = ready.take() {
                tokio::task::spawn_blocking(signal)
                    .await
                    .map_err(io::Error::other)
                    .and_then(|result| result)
            } else {
                Ok(())
            };
            let (end, exit) = if let Err(error) = notified {
                (HubForwardExit::Shutdown, Some(Err(error)))
            } else {
                tokio::select! {
                    biased;
                    stopped = &mut stop => (HubForwardExit::Shutdown, Some(stopped)),
                    Some(()) = commands.recv() => (HubForwardExit::Shutdown, None),
                    end = attachment.forward(&mut client, |counts|live.1.measurements().record(counts)) => (end,None),
                }
            };
            live.1.tests().close();
            let term = finish_session(client, end).await;
            drop(live);
            telemetry.record_event("hub_disconnected", term.reason.code());
            if let Some(result) = exit {
                return result;
            }
            if end == HubForwardExit::DeviceClosed {
                return l2tunnel_client_core::hub_config::hub_termination_to_io_result(&term);
            }
            telemetry.record_event("reconnecting", "re-establishing Hub v2 session");
        }
    }
}
