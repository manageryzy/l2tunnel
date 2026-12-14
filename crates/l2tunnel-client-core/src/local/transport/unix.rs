//! Unix endpoint of the shared local API transport: one private socket path,
//! peer-UID authorization and owned-path cleanup.
use super::invalid;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::task::{Context, Poll};
use tokio::net::{UnixListener, UnixStream};

/// Accepted server-side connection.
pub(super) type ServerStream = UnixStream;

/// Listener owning exactly one private Unix socket path.
pub(super) struct Listener {
    listener: UnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
    uid: u32,
    effective_uid: u32,
}
impl Listener {
    /// Bind only inside an existing private directory owned by the effective UID.
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        let euid = rustix::process::geteuid().as_raw();
        Self::bind_for_owner(path, euid)
    }

    /// Bind inside an existing private directory owned by `owner_uid` and accept
    /// connections from `owner_uid` (requires UID 0 when `owner_uid != geteuid()`,
    /// used by root-elevated Android service owners serving the unprivileged app UID).
    pub(super) fn bind_for_owner(path: &Path, owner_uid: u32) -> io::Result<Self> {
        let euid = rustix::process::geteuid().as_raw();
        if owner_uid != euid && euid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "delegated local API owner requires root effective UID",
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| invalid("socket requires private parent directory"))?;
        let metadata = std::fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || metadata.uid() != owner_uid
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local API parent must be an owned private directory",
            ));
        }
        Self::bind_path(path, owner_uid, euid)
    }

    /// Standalone Hub also permits e.g. /run/l2tunnel-hub.sock. Never
    /// unlink an occupied path or change the parent directory's permissions.
    #[cfg(target_os = "linux")]
    pub(super) fn bind_hub(path: &Path) -> io::Result<Self> {
        let euid = rustix::process::geteuid().as_raw();
        use std::os::unix::fs::DirBuilderExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let metadata = std::fs::metadata(parent)?;
        let mode = metadata.permissions().mode();
        if (metadata.uid() != euid && metadata.uid() != 0)
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hub control directory requires a trusted owner and protected entries",
            ));
        }
        Self::bind_path(path, euid, euid)
    }

    fn bind_path(path: &Path, owner_uid: u32, euid: u32) -> io::Result<Self> {
        let listener = UnixListener::bind(path)?;
        let metadata = std::fs::symlink_metadata(path)?;
        let server = Self {
            listener,
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: owner_uid,
            effective_uid: euid,
        };
        if euid == 0 && owner_uid != 0 {
            let uid = rustix::process::Uid::from_raw(owner_uid);
            let gid = rustix::process::Gid::from_raw(owner_uid);
            rustix::fs::chown(path, Some(uid), Some(gid))?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(server)
    }
    /// Poll the next connection; an accept error ends the server.
    pub(super) fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<Option<UnixStream>>> {
        self.listener
            .poll_accept(cx)
            .map(|accepted| accepted.map(|(stream, _)| Some(stream)))
    }
    /// Only the authorized owner UID (or root itself when running elevated) is served.
    pub(super) fn authorize(&self, stream: &UnixStream) -> io::Result<bool> {
        let peer_uid = stream.peer_cred()?.uid();
        Ok(peer_uid == self.uid || (self.effective_uid == 0 && peer_uid == 0))
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _cleanup = std::fs::remove_file(&self.path);
        }
    }
}

/// Connect and require the server to run as this effective UID.
pub(super) async fn connect(path: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(path).await?;
    if stream.peer_cred()?.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local API server UID mismatch",
        ));
    }
    Ok(stream)
}
