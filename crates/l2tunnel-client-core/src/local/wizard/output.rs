//! One wizard generation owns only the paths it creates. Existing output
//! directories may contain unrelated files or an earlier credential set.
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct Generation {
    files: Vec<PathBuf>,
    directories: Vec<PathBuf>,
}

impl Generation {
    pub(super) fn new(root: &Path, server: &Path, client: &Path) -> io::Result<Self> {
        let mut owned = Self::default();
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if let Some(parent) = root.parent() {
            builder.recursive(true).create(parent)?;
        }
        for dir in [root, server, client] {
            match builder.recursive(false).create(dir) {
                Ok(()) => owned.directories.push(dir.to_owned()),
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(owned)
    }

    pub(super) fn write(&mut self, path: &Path, bytes: &[u8], secret: bool) -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = secret;
        let mut file = options.open(path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    error.kind(),
                    format!(
                        "{} already exists. Choose another wizard output directory.",
                        path.display()
                    ),
                )
            } else {
                error
            }
        })?;
        // Track the file before any fallible writes, including a short write.
        self.files.push(path.to_owned());
        file.write_all(bytes)?;
        file.sync_all()
    }

    pub(super) fn commit(mut self) {
        self.files.clear();
        self.directories.clear();
    }
}

impl Drop for Generation {
    fn drop(&mut self) {
        for file in self.files.iter().rev() {
            let _ = fs::remove_file(file);
        }
        for dir in self.directories.iter().rev() {
            // Never delete files supplied by a user or another concurrent writer.
            let _ = fs::remove_dir(dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::wizard::{
        TlsBundle, WizardCarrier, WizardRequest, generate_pair_with_bundle,
    };

    fn request(carrier: WizardCarrier) -> Result<WizardRequest, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "l2t-wizard-output-{}",
            super::super::hex_encode(&super::super::random_32()?[..12])
        ));
        let mut request = WizardRequest::simple(
            "office".into(),
            carrier,
            "192.0.2.3:443".parse()?,
            None,
            dir,
        );
        request.crawl = false;
        Ok(request)
    }

    #[test]
    fn wizard_output_preserves_existing_credentials_and_unrelated_files()
    -> Result<(), Box<dyn std::error::Error>> {
        for (carrier, two, four, policy_name) in [
            (WizardCarrier::RawPacket, None, None, "raw-policy.json"),
            (
                WizardCarrier::Tcp,
                Some(TlsBundle::Two),
                Some(TlsBundle::Four),
                "maintained-policy.json",
            ),
        ] {
            let request = request(carrier)?;
            let folder = request.output_dir.join("client");
            fs::create_dir_all(&folder)?;
            let unrelated = folder.join("notes");
            fs::write(&unrelated, b"keep")?;
            let generated = generate_pair_with_bundle(&request, four)?;
            let private = generated.server_dir.join("noise-private.key");
            let policy = generated.client_dir.join(policy_name);
            let before = [fs::read(&private)?, fs::read(&policy)?];
            for width in [None, two] {
                assert!(
                    generate_pair_with_bundle(&request, width)
                        .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                );
                assert!(fs::read(&private)? == before[0]);
                assert_eq!(fs::read(&policy)?, before[1]);
                assert_eq!(fs::read(&unrelated)?, b"keep");
            }
            fs::remove_dir_all(request.output_dir)?;
        }
        Ok(())
    }

    #[test]
    fn wizard_output_late_collision_rolls_back_only_new_files()
    -> Result<(), Box<dyn std::error::Error>> {
        for (carrier, two) in [
            (WizardCarrier::RawPacket, None),
            (WizardCarrier::Tcp, Some(TlsBundle::Two)),
        ] {
            let request = request(carrier)?;
            let server = request.output_dir.join("server");
            fs::create_dir_all(&server)?;
            let last = server.join("run-server.sh");
            fs::write(&last, b"prior")?;
            assert!(
                generate_pair_with_bundle(&request, two)
                    .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
            );
            assert_eq!(fs::read(&last)?, b"prior");
            assert_eq!(fs::read_dir(&server)?.count(), 1);
            assert!(!request.output_dir.join("client").exists());
            fs::remove_dir_all(request.output_dir)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wizard_output_rejects_links_in_directory_and_key_slots()
    -> Result<(), Box<dyn std::error::Error>> {
        for (carrier, two, four) in [
            (WizardCarrier::RawPacket, None, None),
            (
                WizardCarrier::Tcp,
                Some(TlsBundle::Two),
                Some(TlsBundle::Four),
            ),
        ] {
            let request = request(carrier)?;
            let target = request.output_dir.join("preserve");
            let client = request.output_dir.join("client");
            fs::create_dir_all(&target)?;
            std::os::unix::fs::symlink(&target, &client)?;
            assert!(generate_pair_with_bundle(&request, two).is_err());
            assert_eq!(fs::read_dir(&target)?.count(), 0);
            fs::remove_file(&client)?;
            fs::create_dir(&client)?;
            let prior = target.join("old.key");
            fs::write(&prior, b"keep")?;
            std::os::unix::fs::symlink(&prior, client.join("member.pk8"))?;
            assert!(generate_pair_with_bundle(&request, four).is_err());
            assert_eq!(fs::read(prior)?, b"keep");
            assert_eq!(fs::read_dir(&client)?.count(), 1);
            assert!(!request.output_dir.join("server").exists());
            fs::remove_dir_all(request.output_dir)?;
        }
        Ok(())
    }
}
