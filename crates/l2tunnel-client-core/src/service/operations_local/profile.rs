//! Read-only profile operations share the same store and error mapping.
use super::*;

impl Handle {
    fn store_failure(&self, error: io::Error) -> OperationReply {
        self.reply(false, &format!("store_{}", snake(error.kind())))
    }

    pub(super) fn list_profiles(&self) -> OperationReply {
        match self.profiles().map(|store| store.list()) {
            Some(Ok(profiles)) => OperationReply {
                profiles: Some(profiles),
                ..self.reply(true, "ok")
            },
            Some(Err(error)) => self.store_failure(error),
            None => self.reply(false, "unsupported"),
        }
    }

    pub(super) fn read_profile(&self, name: &str, keys_only: bool) -> OperationReply {
        let entry = match self.profiles().map(|store| store.get(name)) {
            Some(Ok(Some(entry))) => entry,
            Some(Ok(None)) => return self.reply(false, "unknown_profile"),
            Some(Err(error)) => return self.store_failure(error),
            None => return self.reply(false, "unsupported"),
        };
        let mut result = self.reply(true, "ok");
        if keys_only {
            result.keys = Some(
                entry
                    .document
                    .options
                    .iter()
                    .filter_map(|(option, path)| local::keys::inspect(option, path))
                    .take(local::keys::KEY_REFERENCE_LIMIT)
                    .collect(),
            );
        } else {
            result.profile = Some(entry);
        }
        result
    }

    pub(super) fn validate_profile(&self, name: &str) -> OperationReply {
        match self.profile_check(name) {
            Ok(Some(check)) => OperationReply {
                check: Some(check),
                ..self.reply(true, "ok")
            },
            Ok(None) => self.reply(false, "unknown_profile"),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                self.reply(false, "unsupported")
            }
            Err(error) => self.store_failure(error),
        }
    }
}
