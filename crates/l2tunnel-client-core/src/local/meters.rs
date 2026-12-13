//! Meter CSR reads over the local API (`docs/modules/meter-csr.md`).
//!
//! A register is a u64 at a named path such as
//! `runtime.native_ingress.lane0.user.occupancy_bytes`. Reads page through a
//! whole-segment prefix with a cursor (the last path of the previous page).
//! An absent path means the running profile does not report that meter.
use serde::{Deserialize, Serialize};

/// Most entries in one page (the remote wire limit as well).
pub const METER_PAGE_LIMIT: u16 = l2tunnel_meters::wire::MAX_PAGE_ENTRIES;
/// Estimated JSON bytes allowed in one page, inside the local reply limit.
pub const METER_PAGE_BYTES: usize = 24 * 1024;
/// Longest prefix.
pub const METER_PREFIX_BYTES: usize = l2tunnel_meters::path::MAX_PREFIX_BYTES;

/// Which side's CSR to read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeterSide {
    /// This service's running session.
    Local,
    /// The authenticated peer, over the in-band `Meters` control stream.
    Remote,
}

/// One register.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterEntry {
    /// Register path.
    pub path: String,
    /// Register value.
    pub value: u64,
}

/// One page of a meter read.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterPage {
    /// Side the values come from.
    pub side: MeterSide,
    /// Session generation of the values; a change restarts every series.
    pub generation: u64,
    /// Service-monotonic time of this read (milliseconds since start).
    pub sampled_ms: u64,
    /// Age of the runtime table when read, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
    /// Registers in path order.
    pub entries: Vec<MeterEntry>,
    /// Cursor for the next page, when more registers match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// One register with the identity and time of its own page. Successive
/// pages of a single read can be sampled at different times.
#[derive(Clone, Copy, Debug)]
pub struct MeterReading {
    service: Option<super::ServiceId>,
    side: MeterSide,
    generation: u64,
    sampled_ms: u64,
    /// The reported value, including measured zeroes.
    pub value: u64,
}

impl MeterReading {
    /// Bind the register to the service and session that produced it.
    pub fn new(service: Option<super::ServiceId>, page: &MeterPage, value: u64) -> Self {
        Self {
            service,
            side: page.side,
            generation: page.generation,
            sampled_ms: page.sampled_ms,
            value,
        }
    }

    /// Difference across one advancing series. Missing or reset counters
    /// do not provide a rate interval.
    pub fn rate_since(self, path: &str, previous: Self) -> Option<f64> {
        use l2tunnel_meters::catalog::{Kind, lookup};
        if self.service != previous.service
            || self.side != previous.side
            || self.generation != previous.generation
            || self.sampled_ms <= previous.sampled_ms
        {
            return None;
        }
        let delta = self.value.checked_sub(previous.value)?;
        match lookup(path)?.kind {
            Kind::Counter | Kind::Duration => {
                Some(delta as f64 * 1000.0 / (self.sampled_ms - previous.sampled_ms) as f64)
            }
            _ => None,
        }
    }
}

/// One catalog pattern.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterDescriptor {
    /// Path pattern with placeholders such as `{lane}`.
    pub pattern: String,
    /// `gauge`, `capacity`, `high_water`, `counter`, `duration`, `bucket` or `state`.
    pub kind: String,
    /// Value unit.
    pub unit: String,
    /// `buffer`, `recovery`, `carrier`, `mux` or `meta`.
    pub family: String,
    /// Buffer-inventory row or ledger reference.
    pub row: String,
    /// `reported` or `unavailable`.
    pub state: String,
    /// Why an unavailable meter is never reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One page of the catalog.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeterCatalogPage {
    /// Catalog version.
    pub version: u64,
    /// Patterns in catalog order.
    pub entries: Vec<MeterDescriptor>,
    /// Cursor (the next pattern index) when more patterns match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u32>,
}

impl MeterCatalogPage {
    /// Select one page by absolute pattern index. The service and Android
    /// bridge can both serve the static catalog without a live session.
    pub fn read(prefix: &str, cursor: Option<u32>, limit: u16) -> Result<Self, &'static str> {
        if limit == 0 || limit > METER_PAGE_LIMIT {
            return Err("invalid_limit");
        }
        if l2tunnel_meters::path::validate_prefix(prefix).is_err() {
            return Err("invalid_prefix");
        }
        let start = cursor.unwrap_or(0) as usize;
        let mut entries = Vec::new();
        let mut bytes = 0_usize;
        let mut next = None;
        for (index, descriptor) in l2tunnel_meters::catalog::descriptors()
            .iter()
            .enumerate()
            .skip(start)
        {
            if !descriptor.under(prefix) {
                continue;
            }
            let cost = descriptor.pattern.len() + 160;
            if entries.len() == usize::from(limit) || bytes + cost > METER_PAGE_BYTES {
                next = u32::try_from(index).ok();
                break;
            }
            bytes += cost;
            entries.push(MeterDescriptor::of(descriptor));
        }
        Ok(MeterCatalogPage {
            version: l2tunnel_meters::catalog::VERSION,
            entries,
            next,
        })
    }
}

impl MeterDescriptor {
    /// Local view of one catalog entry.
    pub fn of(descriptor: &l2tunnel_meters::catalog::Descriptor) -> Self {
        let (state, reason) = match descriptor.state {
            l2tunnel_meters::catalog::State::Reported => ("reported", None),
            l2tunnel_meters::catalog::State::Unavailable(reason) => {
                ("unavailable", Some(reason.to_owned()))
            }
        };
        Self {
            pattern: descriptor.pattern.clone(),
            kind: descriptor.kind.as_str().to_owned(),
            unit: descriptor.unit.as_str().to_owned(),
            family: descriptor.family.as_str().to_owned(),
            row: descriptor.row.to_owned(),
            state: state.to_owned(),
            reason,
        }
    }
}

/// Estimated JSON size of one entry in a page.
pub fn entry_bytes(path: &str) -> usize {
    path.len() + 40
}

/// Check a request's prefix, cursor and limit; returns the refusal code.
pub fn check_request(prefix: &str, cursor: Option<&str>, limit: u16) -> Result<(), &'static str> {
    if limit == 0 || limit > METER_PAGE_LIMIT {
        return Err("invalid_limit");
    }
    if l2tunnel_meters::path::validate_prefix(prefix).is_err() {
        return Err("invalid_prefix");
    }
    if let Some(cursor) = cursor
        && (l2tunnel_meters::path::validate(cursor).is_err()
            || !l2tunnel_meters::path::under(prefix, cursor))
    {
        return Err("invalid_cursor");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_meter_catalog_walk_preserves_absolute_cursors() -> Result<(), &'static str> {
        let all = l2tunnel_meters::catalog::descriptors();
        for prefix in [
            "",
            "hub",
            "hub.rx",
            "runtime.wire.hub",
            "runtime.wire.lane0",
            "swift.fec",
            "unknown",
        ] {
            let mut cursor = None;
            let mut actual = Vec::new();
            loop {
                let page = MeterCatalogPage::read(prefix, cursor, 2)?;
                assert!(page.entries.len() <= 2);
                actual.extend(page.entries);
                let Some(next) = page.next else { break };
                assert!(next > cursor.unwrap_or(0));
                assert!(all[next as usize].under(prefix));
                cursor = Some(next);
            }
            let expected = l2tunnel_meters::catalog::under(prefix)
                .map(MeterDescriptor::of)
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "{prefix}");
        }
        Ok(())
    }

    #[test]
    fn hub_meter_rates_require_an_advancing_counter_in_one_series() {
        use crate::local::ServiceId;
        let before = MeterReading {
            service: Some(ServiceId(8)),
            side: MeterSide::Remote,
            generation: 3,
            sampled_ms: 1000,
            value: 10,
        };
        let after = MeterReading {
            sampled_ms: 2600,
            value: 42,
            ..before
        };
        let path = "hub.tx.packets";
        assert_eq!(after.rate_since(path, before), Some(20.0));
        for name in [
            "hub.rate_budget.bps",
            "hub.mtu.device",
            "swift.rtt_us",
            "unknown",
        ] {
            assert_eq!(after.rate_since(name, before), None);
        }
        for stale in [
            MeterReading {
                side: MeterSide::Local,
                ..before
            },
            MeterReading {
                service: Some(ServiceId(9)),
                ..before
            },
            MeterReading {
                generation: 2,
                ..before
            },
            MeterReading {
                sampled_ms: 2600,
                ..before
            },
            MeterReading {
                value: 43,
                ..before
            },
        ] {
            assert_eq!(after.rate_since(path, stale), None);
        }
    }

    #[test]
    fn requests_are_checked() {
        assert_eq!(check_request("", None, 1), Ok(()));
        assert_eq!(check_request("", None, 0), Err("invalid_limit"));
        assert_eq!(check_request("", None, 257), Err("invalid_limit"));
        assert_eq!(check_request("Bad", None, 1), Err("invalid_prefix"));
        assert_eq!(
            check_request("mux", Some("quic.connection"), 1),
            Err("invalid_cursor")
        );
        assert_eq!(check_request("mux", Some("mux.channel.ch0"), 1), Ok(()));
    }

    #[test]
    fn pages_round_trip_strictly() -> Result<(), serde_json::Error> {
        let page = MeterPage {
            side: MeterSide::Remote,
            generation: 2,
            sampled_ms: 10,
            age_ms: Some(3),
            entries: vec![MeterEntry {
                path: "meta.version".into(),
                value: 1,
            }],
            next: None,
        };
        let text = serde_json::to_string(&page)?;
        assert_eq!(
            text,
            r#"{"side":"remote","generation":2,"sampled_ms":10,"age_ms":3,"entries":[{"path":"meta.version","value":1}]}"#
        );
        assert_eq!(serde_json::from_str::<MeterPage>(&text)?, page);
        assert!(serde_json::from_str::<MeterPage>(&text.replace("}]}", "}],\"x\":1}")).is_err());
        Ok(())
    }
}
