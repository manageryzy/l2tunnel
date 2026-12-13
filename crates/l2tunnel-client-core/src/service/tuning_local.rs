//! Local API live-tuning controls (docs/modules/live-tuning.md, decision
//! 10): the session's current setting and choices, and resolving a wanted
//! setting to the exact member of the session's authenticated catalog.
use super::Handle;
use crate::local::{TuningSetting, TuningView};
use l2tunnel::live_tuning::{self, Repair, Setting};
use l2tunnel::record_configuration::{Catalog, Configuration, Descriptor, Profile};
use l2tunnel_management::Role;

/// Swift proposals have their own bounds. A manual Aligned or Packed
/// descriptor stores an exact number of repairs per source block.
fn catalog_setting(descriptor: &Descriptor) -> Option<Setting> {
    let (forward, reverse) = match descriptor.profile() {
        Profile::Swift { .. } => return live_tuning::setting(descriptor).ok(),
        Profile::Aligned { forward, reverse } => (forward, reverse),
        Profile::Packed { forward, reverse } => (&forward.base, &reverse.base),
        _ => return None,
    };
    let geometry = |config: &l2tunnel::aligned::Config| {
        (
            config.recovery.repair_symbols,
            config.recovery.fec.block.max_sources,
        )
    };
    let (repairs, sources) = geometry(forward);
    let device = descriptor.direction(Role::Client).max_native();
    if (repairs, sources) != geometry(reverse)
        || device != descriptor.direction(Role::Server).max_native()
    {
        return None;
    }
    let repair = if repairs == 0 {
        Repair::Off
    } else {
        Repair::Rate {
            numerator: u32::try_from(repairs).ok()?,
            denominator: u32::try_from(sources).ok()?,
        }
    };
    Some(Setting {
        repair,
        device_mtu: u16::try_from(device).ok()?,
        path_mtu: u16::try_from(descriptor.path_mtu()).ok()?,
    })
}

/// At most 64 borrowed members, in canonical catalog order. Only settings
/// with a unique target in the active family belong on the quick controls.
struct CommonChoices<'a> {
    current: &'a Descriptor,
    members: Vec<(Setting, &'a Descriptor)>,
}

impl<'a> CommonChoices<'a> {
    fn new(current: &'a Descriptor, catalog: &'a Catalog) -> Self {
        let members = catalog
            .descriptors()
            .iter()
            .filter_map(|member| catalog_setting(member).map(|setting| (setting, member)))
            .collect();
        Self { current, members }
    }

    fn active(&self, member: &Descriptor) -> bool {
        std::mem::discriminant(self.current.profile()) == std::mem::discriminant(member.profile())
    }

    fn resolve(&self, wanted: Setting) -> Result<&'a Descriptor, &'static str> {
        let mut matches = self
            .members
            .iter()
            .filter_map(|&(setting, member)| (setting == wanted).then_some(member));
        let mut active = matches.clone().filter(|member| self.active(member));
        if let Some(only) = active.next() {
            if active.next().is_none() {
                return Ok(only);
            }
            // Generated Swift choices may share a tuple with a manual entry
            // that changes channels or timers. Prefer the exact derivation.
            let exact = live_tuning::tune(self.current, wanted).map_err(|_| "ambiguous_setting")?;
            return matches
                .find(|member| **member == exact)
                .ok_or("ambiguous_setting");
        }
        // Preserve the v5 fallback for an explicit request naming the
        // only matching member of the whole authenticated catalog.
        let only = matches.next().ok_or("not_in_catalog")?;
        if matches.next().is_some() {
            return Err("ambiguous_setting");
        }
        Ok(only)
    }

    fn reachable(&self) -> impl Iterator<Item = Setting> + '_ {
        self.members.iter().filter_map(|&(setting, member)| {
            (self.active(member) && self.resolve(setting) == Ok(member)).then_some(setting)
        })
    }
}

impl Handle {
    /// The controls of the live session.
    pub(super) fn tuning_view(&self) -> Result<TuningView, &'static str> {
        let backend = self.0.lock().backend.clone();
        let frame = match backend {
            Some(super::ObservedBackend::HubClient(hub)) => return Ok(hub.tuning_view()),
            Some(super::ObservedBackend::HubServer(_)) => return Err("unsupported"),
            Some(super::ObservedBackend::SecureUdpCommon(common)) => common.frame(),
            _ => return Err("closed"),
        };
        let profile = &frame.requested;
        let choices = frame
            .runtime
            .as_ref()
            .map(|runtime| CommonChoices::new(runtime.current.descriptor(), profile.catalog()));
        let current = choices
            .as_ref()
            .and_then(|choices| catalog_setting(choices.current));
        let settings = choices.iter().flat_map(CommonChoices::reachable);
        let device = frame
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.device_mtu)
            .map(crate::secure_udp::common_status::DeviceMtuStatus::from);
        Ok(TuningView::new(
            profile.live_catalog().is_some(),
            current,
            settings,
            device,
        ))
    }

    /// The catalog member a wanted setting names: the current entry with
    /// only the tuned fields changed when the catalog holds it, else the
    /// unique entry in the active protocol family matching `wanted`, otherwise
    /// the single catalog entry with that setting.
    pub(super) fn tuning_target(
        frame: super::SecureUdpCommonFrame,
        wanted: &TuningSetting,
    ) -> Result<Configuration, &'static str> {
        let wanted = wanted.setting().map_err(|_| "invalid_setting")?;
        let current = frame.runtime.as_ref().ok_or("status_unavailable")?.current;
        let choices = CommonChoices::new(current.descriptor(), frame.requested.catalog());
        let target = choices.resolve(wanted)?;
        Configuration::new(current.envelope(), *target).map_err(|_| "invalid_configuration")
    }
}
