//! Starting an authenticated lane publishes its port, telemetry and control
//! endpoints together. Only the carrier owns the task's I/O and send policy.

use super::*;

pub(in crate::hub) struct ClientTask {
    pub pipeline: HubSessionPipeline,
    pub crypto: HubDataCrypto,
    pub vport: VirtualPort,
    pub telemetry: SharedPeerTelemetry,
    pub commands: mpsc::Receiver<HubClientCommand>,
    pub shutdown: watch::Receiver<bool>,
}

impl Established {
    pub(super) fn launch<F>(self, run: impl FnOnce(ClientTask) -> F) -> io::Result<HubClient>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.launch_with_shutdown(watch::channel(false), run)
    }

    // The raw reader starts during bootstrap and follows the same stop signal.
    pub(in crate::hub) fn launch_with_shutdown<F>(
        mut self,
        (shutdown_tx, shutdown): (watch::Sender<bool>, watch::Receiver<bool>),
        run: impl FnOnce(ClientTask) -> F,
    ) -> io::Result<HubClient>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (vport, port_handle) = virtual_port_pair(self.layer, HUB_PORT_QUEUE_CAPACITY)?;
        let (cmd_tx, commands) = mpsc::channel(32);
        let telemetry = SharedPeerTelemetry::for_port(&mut self.pipeline, &vport);
        let primary = HubClientLaneMeta {
            update_lock: Arc::new(tokio::sync::Mutex::new(0)),
            pair_view: Default::default(),
            bundle: None,
            carrier: self.carrier,
            remote: self.remote,
            cid: self.assigned.assigned_cid,
            ssrc: self.assigned.assigned_ssrc,
            telemetry: telemetry.clone(),
            cmd_tx,
            shutdown_tx,
        };
        let task = tokio::spawn(run(ClientTask {
            pipeline: self.pipeline,
            crypto: self.crypto,
            vport,
            telemetry,
            commands,
            shutdown,
        }));
        Ok(HubClient {
            assigned: self.assigned,
            port_handle,
            primary,
            task,
            secondary: None,
            secondary_task: None,
        })
    }

    pub(super) fn launch_stream<S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
        self,
        io: S,
    ) -> io::Result<HubClient> {
        let (reader, writer) = tokio::io::split(io);
        self.launch(move |lane| {
            let deliver = lane.vport.client_delivery();
            session_runner::run_stream_session(
                reader,
                writer,
                lane.pipeline,
                lane.crypto,
                lane.vport,
                deliver,
                lane.telemetry,
                Some(lane.commands),
                lane.shutdown,
                None,
            )
        })
    }
}
