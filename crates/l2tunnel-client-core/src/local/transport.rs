//! Private, bounded local API transport; wire types live in the portable schema.
//!
//! One shared serve loop, framing, bound and dispatch serve both platform
//! endpoints: a private Unix socket (`unix`) or the Windows local API named
//! pipe (`windows`, docs/modules/windows-local-service.md). Only binding,
//! accepting, peer authorization and client connection differ per platform.
use super::framing::*;
use super::*;
use l2tunnel_runtime::initialization_timing::{
    Outcome as TimingOutcome, Owner as TimingOwner, Stage as TimingStage, Timing,
};
use platform::{Listener, ServerStream};
use std::future::Future;
use std::io;
use std::ops::ControlFlow;
use std::path::Path;
#[cfg(all(test, unix))]
use std::path::PathBuf;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
#[cfg(all(test, unix))]
use tokio::io::AsyncWriteExt;
#[cfg(all(test, unix))]
use tokio::net::UnixStream;
use tokio::time::Instant;

#[cfg(unix)]
#[path = "transport/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "transport/windows.rs"]
mod platform;

/// Listener owning exactly one private local API endpoint: a Unix socket
/// path, or on Windows the local API named pipe.
pub struct Server {
    listener: Listener,
}
impl Server {
    /// Unix: bind only inside an existing private directory owned by the
    /// effective UID. Windows: `path` is a pipe name `\\.\pipe\NAME`; the
    /// first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, the
    /// proposed DACL and `PIPE_REJECT_REMOTE_CLIENTS`, and must be owned by
    /// LocalSystem or Administrators. Call inside a Tokio runtime.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            listener: Listener::bind(path.as_ref())?,
        })
    }

    /// Unix: bind inside a private `0700` directory owned by `owner_uid` and
    /// authorize peer connections from `owner_uid` (requires UID 0 when
    /// `owner_uid != geteuid()`).
    #[cfg(unix)]
    pub fn bind_for_owner(path: impl AsRef<Path>, owner_uid: u32) -> io::Result<Self> {
        Ok(Self {
            listener: Listener::bind_for_owner(path.as_ref(), owner_uid)?,
        })
    }
    /// Serve authenticated local requests, at most [`CONCURRENT_CONNECTIONS`]
    /// at a time inside this task; further connections are closed without a
    /// reply. Disconnect does not undo a handler's submitted peer transaction.
    /// Slow/malformed clients are isolated. A version-5 request receives an
    /// explicit `unsupported_version` reply; use [`Self::serve_service`].
    pub async fn serve<F, Fut>(&self, mut handler: F) -> io::Result<()>
    where
        F: FnMut(Request) -> Fut + Send,
        Fut: Future<Output = Response> + Send,
    {
        self.serve_incoming(move |incoming| {
            let legacy = match incoming {
                Incoming::Legacy(request) => Some(handler(request)),
                Incoming::Operations(_) => None,
            };
            async move {
                match legacy {
                    Some(future) => Outgoing::Legacy(Box::new(future.await)),
                    None => Outgoing::Operations(Box::new(OperationReply::code(
                        false,
                        "unsupported_version",
                        None,
                    ))),
                }
            }
        })
        .await
    }
    /// Serve versions 1/4 through `lifecycle_request` and version 5 through
    /// `operations_request` of the one retained service.
    pub async fn serve_service(&self, handle: crate::service::Handle) -> io::Result<()> {
        self.serve_incoming(move |incoming| {
            let handle = handle.clone();
            async move {
                match incoming {
                    Incoming::Legacy(request) => {
                        Outgoing::Legacy(Box::new(handle.lifecycle_request(request).await))
                    }
                    Incoming::Operations(request) => {
                        Outgoing::Operations(Box::new(handle.operations_request(request).await))
                    }
                }
            }
        })
        .await
    }
    async fn serve_incoming<'f, F, Fut>(&'f self, mut handler: F) -> io::Result<()>
    where
        F: FnMut(Incoming) -> Fut + Send,
        Fut: Future<Output = Outgoing> + Send + 'f,
    {
        self.serve_frames(Framing::Local, move |bytes| {
            let incoming = decode_request(bytes)?;
            let limit = match &incoming {
                Incoming::Legacy(request) => response_limit(request.version),
                Incoming::Operations(_) => COMMON_RESPONSE_LIMIT,
            };
            // Read-only long-poll waits can be cancelled when the client
            // closes its connection so closed GUI/CLI followers free
            // their concurrency slot immediately. Mutating submissions
            // always run to completion regardless of client disconnect.
            let cancel_on_eof = matches!(
                &incoming,
                Incoming::Operations(request)
                    if matches!(
                        request.action,
                        OperationAction::Events { .. }
                            | OperationAction::OperationWait { .. }
                            | OperationAction::TestGet { .. }
                    )
            );
            let future = handler(incoming);
            Some(Dispatch {
                limit,
                cancel_on_eof,
                reply: async move { ControlFlow::Continue(future.await) },
            })
        })
        .await
    }

    /// Serve a private v5 endpoint with an application-specific action decoder
    /// and extra response fields. The daemon uses the strict `serve_service`
    /// schema. A `Break` response ends the endpoint after its bounded write,
    /// even if the caller disconnects partway through the reply.
    #[cfg(unix)]
    pub async fn serve_v5_extension<F, Fut>(&self, mut handler: F) -> io::Result<()>
    where
        F: FnMut(serde_json::Value) -> Fut + Send,
        Fut: Future<Output = ControlFlow<serde_json::Value, serde_json::Value>> + Send,
    {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            version: u16,
            action: serde_json::Value,
        }
        self.serve_frames(Framing::Local, move |bytes| {
            let Envelope { version, action } = serde_json::from_slice(bytes).ok()?;
            if version != OPERATIONS_VERSION || !action.is_object() {
                return None;
            }
            let command = action
                .get("command")
                .or_else(|| action.get("type"))?
                .as_str()?;
            Some(Dispatch {
                limit: COMMON_RESPONSE_LIMIT,
                cancel_on_eof: matches!(command, "events" | "operation_wait" | "test_get"),
                reply: handler(action),
            })
        })
        .await
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bind_hub(path: &Path) -> io::Result<Self> {
        Ok(Self {
            listener: Listener::bind_hub(path)?,
        })
    }

    /// Legacy Hub commands share connection admission and deadlines with
    /// the service, while keeping their own single-line wire format.
    #[cfg(target_os = "linux")]
    pub(crate) async fn serve_hub_lines<'f, F, Fut>(&'f self, mut handler: F) -> io::Result<()>
    where
        F: FnMut(serde_json::Value) -> Fut + Send,
        Fut: Future<Output = serde_json::Value> + Send + 'f,
    {
        self.serve_frames(Framing::HubLine, move |bytes| {
            let reply = serde_json::from_slice(bytes).map(&mut handler);
            Some(Dispatch {
                limit: crate::hub_config::HUB_REPLY_LIMIT,
                cancel_on_eof: false,
                reply: async move {
                    ControlFlow::Continue(match reply {
                        Ok(future) => future.await,
                        Err(error) => {
                            serde_json::json!({"ok":false, "error":format!("bad JSON: {error}")})
                        }
                    })
                },
            })
        })
        .await
    }

    async fn serve_frames<'f, F, Fut, T>(
        &'f self,
        framing: Framing,
        mut dispatch: F,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Option<Dispatch<Fut>> + Send,
        Fut: Future<Output = ControlFlow<T, T>> + Send + 'f,
        T: serde::Serialize + Send + Sync + 'f,
    {
        let mut timing = Timing::from_environment(TimingOwner::LocalApi, Instant::now());
        let mut tasks: Vec<Pin<Box<dyn Future<Output = Step> + Send + 'f>>> =
            Vec::with_capacity(CONCURRENT_CONNECTIONS);
        loop {
            let wake = std::future::poll_fn(|cx| {
                let mut ready = None;
                for (index, task) in tasks.iter_mut().enumerate() {
                    if let Poll::Ready(step) = task.as_mut().poll(cx) {
                        ready = Some((index, step));
                        break;
                    }
                }
                if let Some((index, step)) = ready {
                    // Never poll a completed future again.
                    drop(tasks.swap_remove(index));
                    return Poll::Ready(Wake::Step(step));
                }
                self.listener.poll_accept(cx).map(Wake::Accepted)
            })
            .await;
            match wake {
                Wake::Accepted(stream) => {
                    // `None`: a pipe instance failed before any request was read.
                    let Some(mut stream) = stream? else {
                        continue;
                    };
                    let accepted_at = Instant::now();
                    if tasks.len() >= CONCURRENT_CONNECTIONS {
                        // Bounded local service: refuse without reading.
                        continue;
                    }
                    let authorized = self.listener.authorize(&stream).inspect_err(|_| {
                        timing.accepted_at(accepted_at);
                        timing.end_request_at(Instant::now(), TimingOutcome::Failed);
                    })?;
                    if !authorized {
                        timing.accepted_at(accepted_at);
                        timing.end_request_at(Instant::now(), TimingOutcome::Failed);
                        continue;
                    }
                    tasks.push(Box::pin(async move {
                        let frame =
                            tokio::time::timeout(Duration::from_secs(5), framing.read(&mut stream))
                                .await
                                .ok()
                                .and_then(Result::ok);
                        Step::Read {
                            stream,
                            frame,
                            accepted_at,
                            read_at: Instant::now(),
                        }
                    }));
                }
                Wake::Step(Step::Read {
                    mut stream,
                    frame,
                    accepted_at,
                    read_at,
                }) => {
                    let Some(Dispatch {
                        limit,
                        cancel_on_eof,
                        reply: future,
                    }) = frame.as_deref().and_then(&mut dispatch)
                    else {
                        timing.accepted_at(accepted_at);
                        timing.end_request_at(read_at, TimingOutcome::Failed);
                        continue;
                    };
                    tasks.push(Box::pin(async move {
                        let outgoing = if cancel_on_eof {
                            let mut byte = [0u8; 1];
                            tokio::select! {
                                outgoing = future => Some(outgoing),
                                _ = tokio::io::AsyncReadExt::read(&mut stream, &mut byte) => None,
                            }
                        } else {
                            Some(future.await)
                        };
                        let Some(outgoing) = outgoing else {
                            let now = Instant::now();
                            return Step::Done {
                                accepted_at,
                                read_at,
                                handled_at: now,
                                replied_at: now,
                                success: false,
                                stop: false,
                            };
                        };
                        let handled_at = Instant::now();
                        // A disconnected or non-reading client cannot block the API.
                        let (reply, stop) = match outgoing {
                            ControlFlow::Break(value) => (value, true),
                            ControlFlow::Continue(value) => (value, false),
                        };
                        let reply = tokio::time::timeout(
                            Duration::from_secs(5),
                            framing.write(&mut stream, &reply, limit),
                        )
                        .await;
                        Step::Done {
                            accepted_at,
                            read_at,
                            handled_at,
                            replied_at: Instant::now(),
                            success: matches!(reply, Ok(Ok(()))),
                            stop,
                        }
                    }));
                }
                Wake::Step(Step::Done {
                    accepted_at,
                    read_at,
                    handled_at,
                    replied_at,
                    success,
                    stop,
                }) => {
                    // Replay the request's original timestamps as one unit so
                    // concurrent requests keep single-request accounting.
                    timing.accepted_at(accepted_at);
                    timing.enter_at(TimingStage::ApiHandler, read_at);
                    timing.enter_at(TimingStage::ApiReply, handled_at);
                    timing.replied_at(replied_at, success);
                    if stop {
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Framing {
    Local,
    #[cfg(target_os = "linux")]
    HubLine,
}
impl Framing {
    async fn read(self, stream: &mut ServerStream) -> io::Result<Vec<u8>> {
        match self {
            Self::Local => read_frame(stream, REQUEST_LIMIT).await,
            #[cfg(target_os = "linux")]
            Self::HubLine => {
                use crate::hub_config::HUB_REQUEST_LIMIT;
                use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
                let mut line = Vec::new();
                let mut reader = BufReader::new(stream.take((HUB_REQUEST_LIMIT + 1) as u64));
                if reader.read_until(b'\n', &mut line).await? == 0 {
                    return Err(invalid("empty hub request"));
                }
                // Keep accepting a final unterminated line on a half-close.
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if line.len() > HUB_REQUEST_LIMIT {
                    return Err(invalid("hub request exceeds bound"));
                }
                Ok(line)
            }
        }
    }

    async fn write<T: serde::Serialize>(
        self,
        stream: &mut ServerStream,
        value: &T,
        limit: usize,
    ) -> io::Result<()> {
        match self {
            Self::Local => write_json(stream, value, limit).await,
            #[cfg(target_os = "linux")]
            Self::HubLine => {
                use tokio::io::AsyncWriteExt;
                let mut bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
                if bytes.len() > limit {
                    return Err(invalid("hub reply exceeds bound"));
                }
                bytes.push(b'\n');
                stream.write_all(&bytes).await?;
                stream.flush().await
            }
        }
    }
}

/// Connections served at once by one [`Server`].
pub const CONCURRENT_CONNECTIONS: usize = 8;
struct Dispatch<Fut> {
    limit: usize,
    cancel_on_eof: bool,
    reply: Fut,
}
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Outgoing {
    // Boxed: Common/proxy observations make both reply types large.
    Legacy(Box<Response>),
    Operations(Box<OperationReply>),
}
enum Step {
    Read {
        stream: ServerStream,
        frame: Option<Vec<u8>>,
        accepted_at: Instant,
        read_at: Instant,
    },
    Done {
        accepted_at: Instant,
        read_at: Instant,
        handled_at: Instant,
        replied_at: Instant,
        success: bool,
        stop: bool,
    },
}
enum Wake {
    Accepted(io::Result<Option<ServerStream>>),
    Step(Step),
}
/// Submit a local operation. A timeout has unknown remote outcome; query status
/// before retrying a mode change, because an accepted transaction is not rolled back.
pub async fn request(path: impl AsRef<Path>, request: &Request) -> io::Result<Response> {
    if !supported_version(request.version) {
        return Err(invalid("unsupported local API version"));
    }
    tokio::time::timeout(Duration::from_secs(65), async {
        let mut stream = platform::connect(path.as_ref()).await?;
        write_json(&mut stream, request, REQUEST_LIMIT).await?;
        let response: Response = read_json(&mut stream, response_limit(request.version)).await?;
        if response.version != request.version {
            return Err(invalid("unsupported local API response version"));
        }
        Ok(response)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "local request timeout; remote outcome unknown",
        )
    })?
}

/// Submit one version-5 request. The overall deadline covers the request's
/// own long-poll bound plus ten seconds. A timeout after a submission means
/// the outcome is unknown; retry with the same request key or read status.
pub async fn request_operation(
    path: impl AsRef<Path>,
    request: &OperationRequest,
) -> io::Result<OperationReply> {
    let deadline = Duration::from_millis(u64::from(request.action.hold_ms()) + 10_000);
    tokio::time::timeout(deadline, async {
        let mut stream = platform::connect(path.as_ref()).await?;
        write_json(&mut stream, request, REQUEST_LIMIT).await?;
        let reply: OperationReply = read_json(&mut stream, COMMON_RESPONSE_LIMIT).await?;
        if reply.version != OPERATIONS_VERSION {
            return Err(invalid("unsupported local API response version"));
        }
        Ok(reply)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "local request timeout; outcome unknown",
        )
    })?
}

#[cfg(all(test, unix))]
#[path = "transport_operations_tests.rs"]
mod operations_tests;
#[cfg(all(test, unix))]
#[path = "tests.rs"]
mod tests;
