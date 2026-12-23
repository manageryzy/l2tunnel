//! Android keeps the monitor, protected socket policy and the original
//! attachment. The service owns admission, setup, retries and termination.
use super::*;
use service::{Completed, Handle, OperationId, SubmitError, hub_backend::HubClientPlan};

pub(super) struct Owner {
    pub(super) api: local::Server,
    pub(super) parent: tokio::net::UnixStream,
    pub(super) telemetry: Arc<HubTelemetry>,
    pub(super) attachment: HubAttachment,
    pub(super) profile: HubClientFileConfig,
    pub(super) lookup: Option<service::HubLookup>,
    pub(super) directory: PathBuf,
    pub(super) protector: Option<HubSocketProtector>,
}

pub(super) fn rejected(error: SubmitError) -> io::Error {
    io::Error::other(format!("Hub service operation rejected: {error:?}"))
}

pub(super) struct Host {
    pub(super) api: local::Server,
    parent: tokio::net::UnixStream,
    pub(super) telemetry: Arc<HubTelemetry>,
    pub(super) handle: Handle,
    pub(super) initial: OperationId,
    pub(super) ready: tokio::sync::watch::Sender<bool>,
}

impl Owner {
    pub(super) fn start(self) -> io::Result<(Host, service::Run)> {
        let Self {
            api,
            parent,
            telemetry,
            attachment,
            profile,
            lookup,
            directory,
            protector,
        } = self;
        let observer = Arc::clone(&telemetry);
        let (ready, gate) = tokio::sync::watch::channel(false);
        let (handle, run) = service::channel_with_resolving_hub_client(
            HubClientPlan {
                config: profile,
                base_dir: directory,
            },
            attachment,
            gate,
            protector,
            lookup,
            move |session| observer.replace_session(session),
        )?;
        handle.set_auto_recovery(service::AutoRecoveryPolicy {
            max_attempts: mobile_recovery().max_attempts,
            ..service::AutoRecoveryPolicy::default_enabled()
        });
        let _ = handle.enable_stop();
        let initial = handle
            .connect_retained(handle.next_key().map_err(rejected)?)
            .map_err(rejected)?
            .operation;
        Ok((
            Host {
                api,
                parent,
                telemetry,
                handle,
                initial,
                ready,
            },
            run,
        ))
    }

    pub(super) async fn run(
        self,
        ready: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let (host, run) = self.start()?;
        host.run(run, ready).await
    }
}

impl Host {
    pub(super) async fn run(
        mut self,
        run: service::Run,
        ready: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        tokio::select! {
            result = run => result.and_then(|()|Err(io::Error::other("Hub service owner stopped"))),
            result = async {
                let result = self.supervise(ready).await;
                let released = self.release().await;
                result.and(released)
            } => result,
        }
    }

    async fn supervise(
        &mut self,
        ready: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let mut byte = [0];
        let stop = async {
            tokio::select! {
                result = self.parent.read(&mut byte) => result.map(|_| ()),
                result = serve_hub_local_api(&self.api, &self.telemetry, &self.handle) => result,
            }
        };
        tokio::pin!(stop);
        let result = tokio::select! {
            biased;
            result = self.handle.wait(self.initial) => result.map_err(rejected)?,
            stopped = &mut stop => return stopped,
        };
        match result {
            Completed::Connected { .. } => tokio::task::spawn_blocking(ready)
                .await
                .map_err(io::Error::other)??,
            Completed::Failed(error) => return Err(error.kind.into()),
            _ => return Err(io::ErrorKind::Interrupted.into()),
        }
        self.ready.send_replace(true);
        let mut changes = self.handle.subscribe();
        loop {
            let snapshot = self.handle.snapshot();
            if snapshot.terminal.is_some()
                && let Some(service::Observation::HubClient(frame)) = snapshot.runtime
                && let Some(term) = frame.termination
                && matches!(
                    term.reason,
                    l2tunnel_runtime::hub::HubSessionExitReason::DeviceClosed
                )
            {
                return l2tunnel_client_core::hub_config::hub_termination_to_io_result(&term);
            }
            tokio::select! {
                stopped = &mut stop => return stopped,
                result = changes.changed() => result.map_err(io::Error::other)?,
            }
        }
    }

    // The API is closed to new commands. Cancel any user setup and wait for
    // its actual result before submitting stop. Stop also cancels unkeyed
    // recovery, including an attempt already waiting for authentication.
    async fn release(&self) -> io::Result<()> {
        if let Some(operation) = self.handle.snapshot().operation {
            let _ = self.handle.cancel(operation);
            self.handle.wait(operation).await.map_err(rejected)?;
        }
        let key = self.handle.next_key().map_err(rejected)?;
        let accepted = self.handle.stop(key).map_err(rejected)?;
        match self
            .handle
            .wait(accepted.operation)
            .await
            .map_err(rejected)?
        {
            Completed::Aborted => Ok(()),
            Completed::Failed(error) => Err(error.kind.into()),
            _ => Err(io::Error::other("Hub stop did not release session")),
        }
    }
}
