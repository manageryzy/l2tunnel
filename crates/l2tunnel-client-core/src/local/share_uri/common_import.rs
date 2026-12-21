//! Each Common import owns its files until the consuming frontend saves them.
//! Existing profiles keep their own paths even when two names are identical.
use super::*;
use std::fs;
use std::path::Component;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct Files {
    path: PathBuf,
    keep: AtomicBool,
}

impl Drop for Files {
    fn drop(&mut self) {
        if !self.keep.load(Ordering::Acquire) {
            // Only the exclusive directory we created, never the provided parent.
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Ownership shared between an editor and its outstanding save. The last
/// owner cleans up an abandoned import, including a partially written one.
#[derive(Clone, Debug)]
#[must_use]
pub struct PendingCommonImport(Arc<Files>);

impl PartialEq for PendingCommonImport {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for PendingCommonImport {}

impl PendingCommonImport {
    fn create(parent: &Path) -> Result<Self, ShareUriError> {
        if parent.as_os_str().is_empty() || parent.components().any(|c| c == Component::ParentDir) {
            return Err(err("invalid Common import directory"));
        }
        let parent = std::path::absolute(parent).map_err(|e| err(e.to_string()))?;
        if parent.to_str().is_none() {
            return Err(err("Common import directory must be valid UTF-8"));
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .recursive(true)
            .create(&parent)
            .map_err(|e| err(e.to_string()))?;
        if !fs::symlink_metadata(&parent).is_ok_and(|meta| meta.is_dir()) {
            return Err(err("Common import destination must be a real directory"));
        }
        // Never derive a filename from a URI field. An existing name, symlink
        // or concurrent creator fails the exclusive mkdir without cleanup.
        let path = parent.join(format!("import-{}", hex_encode(&random_32_bytes()?[..12])));
        builder
            .recursive(false)
            .create(&path)
            .map_err(|e| err(e.to_string()))?;
        Ok(Self(Arc::new(Files {
            path,
            keep: AtomicBool::new(false),
        })))
    }

    /// Retain the generation once a saved or exported document can reference it.
    pub fn keep(&self) {
        self.0.keep.store(true, Ordering::Release);
    }

    /// The editor may have switched roles or replaced every imported path.
    pub fn referenced_by(&self, document: &ProfileDocument) -> bool {
        document
            .options
            .values()
            .any(|value| Path::new(value).starts_with(&self.0.path))
    }

    /// Check the frame before submission. A local serialization error after
    /// opening the control socket would otherwise look like a lost reply.
    pub fn check_save(&self, change: &crate::local::ProfileChange) -> Result<(), ShareUriError> {
        use crate::local::{OperationAction, OperationRequest, framing::REQUEST_LIMIT};
        let request = OperationRequest::new(OperationAction::Profile {
            change: change.clone(),
            request_key: u64::MAX,
        });
        if serde_json::to_vec(&request)
            .map_err(|e| err(e.to_string()))?
            .len()
            > REQUEST_LIMIT
        {
            return Err(err("imported profile exceeds the local API request limit"));
        }
        Ok(())
    }
}

impl ShareProfile {
    /// Materialize one Common profile without mutating a prior import.
    /// Keep the returned owner until the editor or save operation finishes.
    pub fn stage_profile_document(
        &self,
        key_dir: Option<&Path>,
    ) -> Result<(ProfileDocument, Option<PendingCommonImport>), ShareUriError> {
        self.validate()?;
        let pending = key_dir.map(PendingCommonImport::create).transpose()?;
        let document =
            self.materialize_common_document(pending.as_ref().map(|p| p.0.path.as_path()))?;
        document.validate().map_err(err)?;
        Ok((document, pending))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(carrier: &str, byte: u8) -> Result<ShareProfile, ShareUriError> {
        let mut link = ShareProfile::decode(&format!(
            "l2tunnel://v1/connect?name=office&peer=192.0.2.3%3A443&cover=tls-like&carrier={carrier}"
        ))?;
        link.secrets.noise_private = Some([byte; 32]);
        Ok(link)
    }

    #[test]
    fn common_import_same_name_preserves_saved_keys_and_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = PendingCommonImport::create(&std::env::temp_dir().canonicalize()?)?;
        let base = owner.0.path.join("office");
        let first = link("raw-packet", 1)?.to_profile_document(Some(&base))?;
        let files = [
            "--common-transaction-plan",
            "--raw-policy",
            "--noise-private-key-file",
        ];
        let original = files
            .iter()
            .map(|key| fs::read(&first.options[*key]))
            .collect::<io::Result<Vec<_>>>()?;
        let next = link("raw-packet", 2)?.to_profile_document(Some(&base))?;
        for (key, bytes) in files.iter().zip(&original) {
            assert_ne!(first.options[*key], next.options[*key]);
            assert_eq!(&fs::read(&first.options[*key])?, bytes);
        }
        assert_ne!(
            fs::read(&first.options["--noise-private-key-file"])?,
            fs::read(&next.options["--noise-private-key-file"])?
        );
        Ok(())
    }

    #[test]
    fn common_import_same_name_preserves_saved_bundle_across_versions_and_widths()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = PendingCommonImport::create(&std::env::temp_dir().canonicalize()?)?;
        let base = owner.0.path.join("office");
        let first = link("tcp-bundle-2", 1)?.to_profile_document(Some(&base))?;
        let files = [
            "--common-transaction-plan",
            "--maintained-policy",
            "--noise-private-key-file",
        ];
        let original = files
            .iter()
            .map(|key| fs::read(&first.options[*key]))
            .collect::<io::Result<Vec<_>>>()?;
        let first_policy: serde_json::Value = serde_json::from_slice(&original[1])?;
        assert_eq!(first_policy["version"], 2);
        assert_eq!(first_policy["transport"]["lanes"], 2);
        for (carrier, version, lanes) in [("tcp", 1, None), ("tcp-bundle-4", 2, Some(4))] {
            let next = link(carrier, 2)?.to_profile_document(Some(&base))?;
            let policy: serde_json::Value =
                serde_json::from_slice(&fs::read(&next.options["--maintained-policy"])?)?;
            assert_eq!(policy["version"], version);
            assert_eq!(policy["transport"]["lanes"].as_u64(), lanes);
            for (key, bytes) in files.iter().zip(&original) {
                assert_ne!(first.options[*key], next.options[*key]);
                assert_eq!(&fs::read(&first.options[*key])?, bytes);
            }
        }
        Ok(())
    }

    #[test]
    fn common_import_failed_or_abandoned_drafts_leave_no_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = PendingCommonImport::create(&std::env::temp_dir().canonicalize()?)?;
        let base = &owner.0.path;
        for carrier in ["raw-packet", "tcp-bundle-4"] {
            let mut link = link(carrier, 3)?;
            let (doc, pending) = link.stage_profile_document(Some(base))?;
            let pending = pending.ok_or("missing owner")?;
            let key = Path::new(&doc.options["--noise-private-key-file"]);
            assert!(pending.referenced_by(&doc));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&pending.0.path)?.permissions().mode() & 0o077,
                    0
                );
                assert_eq!(fs::metadata(key)?.permissions().mode() & 0o077, 0);
            }
            let saving = pending.clone();
            let mut oversized = doc.clone();
            for n in 0..9 {
                oversized
                    .options
                    .insert(format!("--option-{n}"), "a".repeat(512));
            }
            oversized.validate().map_err(err)?;
            assert!(
                pending
                    .check_save(&crate::local::ProfileChange::Save {
                        name: "office".into(),
                        document: oversized,
                        expected_revision: None,
                    })
                    .is_err()
            );
            drop(pending);
            assert!(key.is_file());
            drop(saving);
            assert!(!key.exists());
            // URI-level validation succeeds. Profile validation fails after
            // writing the key, exercising cleanup of a partial import.
            link.tune_repair = Some("x".repeat(513));
            link.validate()?;
            assert!(link.to_profile_document(Some(base)).is_err());
            assert_eq!(fs::read_dir(base)?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn common_import_rejects_traversal_and_linked_destinations()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = PendingCommonImport::create(&std::env::temp_dir().canonicalize()?)?;
        let base = &owner.0.path;
        let link = link("tcp", 4)?;
        // PathBuf::join resolves ".." on verbatim Windows paths. Preserve the
        // original components so the importer itself must reject the input.
        let mut input = base.as_os_str().to_owned();
        for part in ["dir", "..", "other"] {
            input.push(std::path::MAIN_SEPARATOR_STR);
            input.push(part);
        }
        let path = Path::new(&input);
        assert!(path.components().any(|c| c == Component::ParentDir));
        assert!(matches!(
            link.to_profile_document(Some(path)),
            Err(ShareUriError(reason)) if reason == "invalid Common import directory"
        ));
        assert_eq!(fs::read_dir(base)?.count(), 0);
        #[cfg(unix)]
        {
            let target = base.join("original");
            fs::create_dir(&target)?;
            let alias = base.join("alias");
            std::os::unix::fs::symlink(&target, &alias)?;
            assert!(link.to_profile_document(Some(&alias)).is_err());
            assert_eq!(fs::read_dir(target)?.count(), 0);
        }
        Ok(())
    }
}
