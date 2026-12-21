//! Complete actual backing of one common Engine; external I/O stays separate.
use super::*;
use std::mem::size_of;

/// Explicit inline-plus-heap allowance for the complete Engine owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Complete actual owner capacity, without allocator/RSS/kernel overhead.
    pub capacity_bytes: usize,
}

/// Observed retained layouts, including all idle nested backing exactly once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    /// Original complete allowance.
    pub limit_bytes: usize,
    /// Actual inline Engine, including Pipeline and selected record headers.
    pub fixed_bytes: usize,
    /// Actual complete Pipeline heap.
    pub pipeline_bytes: usize,
    /// Actual selected record heap, excluding its already inline header.
    pub record_bytes: usize,
    /// Actual optional ACK-ingress heap, excluding its already inline header.
    pub ingress_bytes: usize,
    /// Actual selected fragment slabs and maintained reassembly heaps.
    pub fragment_bytes: usize,
    /// Independent native delivery controller, identities and physical witness bitmaps.
    pub native_window_bytes: usize,
    /// Exact fixed plus nested heap layouts.
    pub capacity_bytes: usize,
    /// Explicit successful nonzero constructor reservations.
    pub allocations: usize,
}

/// Construction failures, distinct from live record processing errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Existing complete configuration, capabilities or geometry refused.
    Engine(super::Error),
    /// Actual complete common queue construction failed.
    Pipeline(pipeline::storage::Error),
    /// Actual single Swift backing failed.
    Swift(swift::storage::Error),
    /// Actual Aligned/Packed backing failed.
    Aligned(aligned::storage::Error),
    /// Actual complete codec/rolling/scratch backing refused.
    Rolling(rolling_records::Error),
    /// Actual bounded optional ACK-ingress plan or construction refused.
    Ingress(pipeline::ack_coalescing::Error),
    /// Actual selected fragment planning or fallible backing refused.
    Fragment(FragmentStorageError),
    /// A complete layout or allocation count cannot be represented.
    Layout,
    /// Complete actual owner exceeds its explicit allowance.
    Limit {
        /// Required complete capacity.
        required: usize,
        /// Supplied complete allowance.
        limit: usize,
    },
    /// Actual nested observations disagree with the complete plan.
    Invariant,
}
impl fmt::Display for Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "common record storage: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant)] // Bounded pure plans require no allocating indirection.
enum RecordPlan {
    Striped(crate::striped_records::StoragePlan),
    Swift(swift::storage::Plan),
    Aligned(aligned::storage::Plan),
    Packed(aligned::storage::Plan),
    AlignedCompact(aligned::compact_storage::Plan),
    PackedCompact(aligned::compact_storage::Plan),
    Rolling(rolling_records::storage::Plan),
    Research(crate::research_records::storage::Plan),
    Connections(crate::connection_records::storage::Plan),
}
// Keep each large intermediate Result in the selected family's own stack
// frame while planning or constructing an inline record owner.
fn selected<T, E, R>(
    build: impl FnOnce() -> Result<T, E>,
    variant: impl FnOnce(T) -> R,
    error: impl FnOnce(E) -> Error,
) -> Result<R, Error> {
    match build() {
        Ok(value) => Ok(variant(value)),
        Err(cause) => Err(error(cause)),
    }
}

impl RecordPlan {
    fn for_engine(
        config: &configuration::Configuration,
        context: Context,
        ingress: Option<rolling_records::IngressLimits>,
        framing: Option<rolling_records::OutputFraming>,
    ) -> Result<Self, Error> {
        if let configuration::Profile::Striped { forward, reverse } = config.descriptor().profile()
        {
            return selected(
                || crate::striped_records::StoragePlan::new(*forward, *reverse, context.role),
                Self::Striped,
                Error::Engine,
            );
        }
        if let configuration::Profile::Research { config, stream } = config.descriptor().profile() {
            return selected(
                || {
                    crate::research_records::storage::Plan::for_endpoint_with_output_framing(
                        *config,
                        context,
                        *stream,
                        Tick(0),
                        rolling_records::CopyPolicies::ONE,
                        ingress,
                        framing,
                    )
                },
                Self::Research,
                Error::Rolling,
            );
        }
        if let configuration::Profile::Rolling { config, stream } = config.descriptor().profile() {
            return selected(
                || {
                    rolling_records::storage::Plan::for_endpoint_with_output_framing(
                        *config,
                        context,
                        *stream,
                        Tick(0),
                        rolling_records::CopyPolicies::ONE,
                        ingress,
                        framing,
                    )
                },
                Self::Rolling,
                Error::Rolling,
            );
        }
        if let configuration::Profile::RollingCopies {
            config,
            stream,
            copies,
        } = config.descriptor().profile()
        {
            return selected(
                || {
                    rolling_records::storage::Plan::for_endpoint_with_output_framing(
                        *config,
                        context,
                        *stream,
                        Tick(0),
                        *copies,
                        ingress,
                        framing,
                    )
                },
                Self::Rolling,
                Error::Rolling,
            );
        }
        let local = config.descriptor().local(context.role);
        if let (
            configuration::DirectionProfile::PerConnectionCompact(send),
            configuration::DirectionProfile::PerConnectionCompact(receive),
        ) = (local.send().profile(), local.receive().profile())
        {
            return selected(
                || connections::Connections::plan(*send, *receive),
                Self::Connections,
                Error::Engine,
            );
        }
        match (local.send().profile(), local.receive().profile()) {
            (
                configuration::DirectionProfile::Swift(send),
                configuration::DirectionProfile::Swift(receive),
            ) => selected(
                || swift::storage::Plan::for_engine(*send, *receive),
                Self::Swift,
                Error::Swift,
            ),
            (
                configuration::DirectionProfile::Aligned(send),
                configuration::DirectionProfile::Aligned(receive),
            ) => selected(
                || aligned::storage::Plan::for_duplex(*send, *receive),
                Self::Aligned,
                Error::Aligned,
            ),
            (
                configuration::DirectionProfile::Packed(send),
                configuration::DirectionProfile::Packed(receive),
            ) => selected(
                || aligned::storage::Plan::for_packed_duplex(*send, *receive),
                Self::Packed,
                Error::Aligned,
            ),
            (
                configuration::DirectionProfile::AlignedCompact(send),
                configuration::DirectionProfile::AlignedCompact(receive),
            ) => selected(
                || aligned::compact_storage::Plan::for_duplex(*send, *receive),
                Self::AlignedCompact,
                Error::Aligned,
            ),
            (
                configuration::DirectionProfile::PackedCompact(send),
                configuration::DirectionProfile::PackedCompact(receive),
            ) => selected(
                || aligned::compact_storage::Plan::for_packed_duplex(*send, *receive),
                Self::PackedCompact,
                Error::Aligned,
            ),
            _ => Err(Error::Engine(super::Error::Configuration)),
        }
    }
    fn heap_bytes(self) -> usize {
        match self {
            Self::Striped(plan) => plan.heap_bytes(),
            Self::Swift(plan) => plan.capacity_bytes(),
            Self::Aligned(plan) | Self::Packed(plan) => plan.capacity_bytes(),
            Self::AlignedCompact(plan) | Self::PackedCompact(plan) => plan.capacity_bytes(),
            Self::Rolling(plan) => plan.capacity_bytes(),
            Self::Research(plan) => plan.capacity_bytes(),
            Self::Connections(plan) => plan.heap_bytes(),
        }
    }
    fn construct(self, context: Context) -> Result<Owner, Error> {
        let recovery = owner::recovery_context(context);
        match self {
            Self::Striped(plan) => {
                selected(|| plan.construct(context), Owner::Striped, Error::Engine)
            }
            Self::Connections(plan) => selected(
                || connections::Connections::new(plan, context),
                Owner::Connections,
                Error::Engine,
            ),
            Self::Swift(plan) => {
                let capacity_bytes = size_of::<swift::storage::Owned>()
                    .checked_add(plan.capacity_bytes())
                    .ok_or(Error::Layout)?;
                selected(
                    || swift::storage::Owned::new(plan, swift::storage::Limits { capacity_bytes }),
                    Owner::Swift,
                    Error::Swift,
                )
            }
            Self::Aligned(plan) => selected(
                || {
                    aligned::Endpoint::new_reserved_with_plan(
                        plan,
                        recovery,
                        aligned::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::Aligned,
                Error::Aligned,
            ),
            Self::Packed(plan) => selected(
                || {
                    aligned::packed::Endpoint::new_reserved_with_plan(
                        plan,
                        recovery,
                        aligned::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::packed,
                Error::Aligned,
            ),
            Self::AlignedCompact(plan) => selected(
                || {
                    aligned::Endpoint::new_compact_reserved_with_plan(
                        plan,
                        recovery,
                        aligned::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::Aligned,
                Error::Aligned,
            ),
            Self::PackedCompact(plan) => selected(
                || {
                    aligned::packed::Endpoint::new_compact_reserved_with_plan(
                        plan,
                        recovery,
                        aligned::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::packed,
                Error::Aligned,
            ),
            Self::Rolling(plan) => selected(
                || {
                    rolling_records::Endpoint::new_reserved_with_copies(
                        plan,
                        rolling_records::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::Rolling,
                Error::Rolling,
            ),
            Self::Research(plan) => selected(
                || {
                    crate::research_records::Endpoint::new_reserved_with_copies(
                        plan,
                        rolling_records::storage::Limits {
                            capacity_bytes: plan.capacity_bytes(),
                        },
                    )
                },
                Owner::Research,
                Error::Rolling,
            ),
        }
    }
}

/// Validated complete immutable Engine policy and actual nested layouts.
#[derive(Clone, Copy)]
pub struct Plan {
    configuration: configuration::Configuration,
    context: Context,
    geometry: Geometry,
    native_limits: NativeLimits,
    parameters: Parameters,
    pipeline: pipeline::storage::Plan,
    record: RecordPlan,
    ingress: Option<pipeline::ack_coalescing::Plan>,
    fragments: Option<fragment::Plan>,
    compact_feedback: Option<usize>,
    native_window: Option<native_window::Plan>,
    heap_bytes: usize,
    capacity_bytes: usize,
}
impl Plan {
    /// Validate actual capabilities/geometry and every nested layout without allocation.
    pub fn for_engine(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
    ) -> Result<Self, Error> {
        Self::for_engine_with_ingress(configuration, context, geometry, native_limits, None)
    }
    /// Bind optional Benchmark ingress to the actual issuing Pipeline before allocation.
    /// An owned-TCP label cannot install a missing TCP endpoint owner.
    pub fn for_engine_with_ingress(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
    ) -> Result<Self, Error> {
        Self::for_engine_with_options(
            configuration,
            context,
            geometry,
            native_limits,
            ingress,
            None,
        )
    }
    /// Bind independent native-ACK and authenticated Rolling wire-input custody.
    /// Inactive families allocate no Rolling input queue.
    pub fn for_engine_with_options(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
        rolling_ingress: Option<rolling_records::IngressLimits>,
    ) -> Result<Self, Error> {
        Self::for_engine_with_fragmentation(
            configuration,
            context,
            geometry,
            native_limits,
            ingress,
            rolling_ingress,
            None,
        )
    }
    /// Explicit selected Rolling fragmentation; None retains the original MTU refusal.
    pub fn for_engine_with_fragmentation(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
        rolling_ingress: Option<rolling_records::IngressLimits>,
        fragments: Option<FragmentPolicy>,
    ) -> Result<Self, Error> {
        Self::for_selected(
            configuration,
            context,
            geometry,
            native_limits,
            ingress,
            rolling_ingress,
            fragments,
            None,
        )
    }

    /// Plan exact selected data/strong-feedback wire sizes before allocating the
    /// same actual owners. Legacy backing remains an explicit conservative bound.
    #[allow(clippy::too_many_arguments)]
    pub fn for_engine_with_compact_wire(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
        rolling_ingress: Option<rolling_records::IngressLimits>,
        feedback_overhead: usize,
    ) -> Result<Self, Error> {
        Self::for_selected(
            configuration,
            context,
            geometry,
            native_limits,
            ingress,
            rolling_ingress,
            None,
            Some(feedback_overhead),
        )
    }

    /// Plan selected compact bodies with the existing explicit whole-group fragment policy.
    #[allow(clippy::too_many_arguments)]
    pub fn for_engine_with_compact_wire_and_fragmentation(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
        rolling_ingress: Option<rolling_records::IngressLimits>,
        fragments: Option<FragmentPolicy>,
        feedback_overhead: usize,
    ) -> Result<Self, Error> {
        Self::for_selected(
            configuration,
            context,
            geometry,
            native_limits,
            ingress,
            rolling_ingress,
            fragments,
            Some(feedback_overhead),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn for_selected(
        configuration: configuration::Configuration,
        context: Context,
        geometry: Geometry,
        native_limits: NativeLimits,
        ingress: Option<pipeline::ack_coalescing::Policy>,
        rolling_ingress: Option<rolling_records::IngressLimits>,
        fragments: Option<FragmentPolicy>,
        compact_feedback: Option<usize>,
    ) -> Result<Self, Error> {
        let parameters = parameters_selected(
            &configuration,
            context,
            geometry,
            native_limits,
            fragments,
            compact_feedback,
        )
        .map_err(Error::Engine)?;
        if super::proxy_records::selected(&configuration)
            && (ingress.is_some() || rolling_ingress.is_some() || fragments.is_some())
        {
            return Err(Error::Engine(super::Error::Unsupported(
                Capability::TcpProxy,
            )));
        }
        let fragments = fragments
            .map(|policy| {
                let selected = compact_feedback
                    .map(|overhead| {
                        let local = configuration.descriptor().local(context.role);
                        compact_wire::maximums(local.send().profile(), local.receive().profile())
                            .map(|(_, feedback)| (overhead, feedback))
                    })
                    .transpose()
                    .map_err(Error::Engine)?;
                fragment::Plan::new(policy, context, parameters.send_max, selected)
                    .map_err(Error::Fragment)
            })
            .transpose()?;
        if let Some(policy) = ingress {
            for value in [policy.interval, policy.max_hold] {
                let micros = u64::try_from(value.as_micros())
                    .map_err(|_| Error::Engine(super::Error::Time))?;
                if Duration::from_micros(micros) != value {
                    return Err(Error::Engine(super::Error::Time));
                }
            }
        }
        if ingress.is_some_and(|p| p.selection != pipeline::ack_coalescing::Selection::Benchmark) {
            return Err(Error::Engine(super::Error::Unsupported(
                Capability::TcpProxy,
            )));
        }
        let local = configuration.descriptor().local(context.role);
        let pipeline = pipeline::storage::Plan::for_pipeline(local.send().common().pipeline())
            .map_err(Error::Pipeline)?;
        let record = RecordPlan::for_engine(
            &configuration,
            context,
            rolling_ingress,
            fragments.map(|plan| plan.policy().output_framing()),
        )?;
        let ingress = ingress
            .map(|policy| {
                pipeline::ack_coalescing::Plan::for_pipeline(pipeline.config(), policy)
                    .map_err(Error::Ingress)
            })
            .transpose()?;
        let native_window =
            native_window::Plan::new(&configuration, context.role, parameters.witnesses)
                .map_err(Error::Engine)?;
        let heap_bytes = pipeline
            .capacity_bytes()
            .checked_add(record.heap_bytes())
            .and_then(|bytes| {
                bytes.checked_add(native_window.map_or(0, native_window::Plan::heap_bytes))
            })
            .and_then(|bytes| bytes.checked_add(ingress.map_or(0, |plan| plan.capacity_bytes())))
            .and_then(|bytes| bytes.checked_add(fragments.map_or(0, fragment::Plan::heap_bytes)))
            .ok_or(Error::Layout)?;
        let capacity_bytes = size_of::<Engine>()
            .checked_add(heap_bytes)
            .ok_or(Error::Layout)?;
        Ok(Self {
            configuration,
            context,
            geometry,
            native_limits,
            parameters,
            pipeline,
            record,
            ingress,
            fragments,
            compact_feedback,
            native_window,
            heap_bytes,
            capacity_bytes,
        })
    }
    /// Explicit selected final-feedback overhead; None retains legacy bodies.
    pub const fn compact_feedback_overhead(&self) -> Option<usize> {
        self.compact_feedback
    }
    /// Exact complete canonical configuration, without clamping or omitted fields.
    pub const fn configuration(&self) -> &configuration::Configuration {
        &self.configuration
    }
    /// Exact trusted local origin labels, without authentication authority.
    pub const fn context(&self) -> Context {
        self.context
    }
    /// Pre-admit optional exact Rolling/Research wait diagnostics into this plan.
    /// Other families remain unchanged; existing complete owner limits still apply.
    pub fn with_rolling_wait_diagnostics(mut self) -> Result<Self, Error> {
        let before = self.record.heap_bytes();
        self.record = match self.record {
            RecordPlan::Rolling(plan) => {
                RecordPlan::Rolling(plan.with_wait_diagnostics().map_err(Error::Rolling)?)
            }
            RecordPlan::Research(plan) => {
                RecordPlan::Research(plan.with_wait_diagnostics().map_err(Error::Rolling)?)
            }
            other => other,
        };
        let extra = self
            .record
            .heap_bytes()
            .checked_sub(before)
            .ok_or(Error::Layout)?;
        self.heap_bytes = self.heap_bytes.checked_add(extra).ok_or(Error::Layout)?;
        self.capacity_bytes = self
            .capacity_bytes
            .checked_add(extra)
            .ok_or(Error::Layout)?;
        Ok(self)
    }
    /// Select RawPacket recovery on Swift channels without growing the
    /// already accounted sender storage or changing the descriptor.
    pub fn with_raw_recovery(mut self) -> Self {
        if let RecordPlan::Swift(plan) = self.record {
            self.record = RecordPlan::Swift(plan.with_raw_recovery());
        }
        self
    }
    /// Attach only sender-local Swift FEC controllers, accounting for their
    /// exact per-channel state in both initial and replacement engines.
    pub fn with_adaptive_swift(mut self) -> Result<Self, Error> {
        if let RecordPlan::Swift(plan) = self.record {
            let adaptive = plan.with_adaptive_fec().map_err(Error::Swift)?;
            let extra = adaptive
                .capacity_bytes()
                .checked_sub(plan.capacity_bytes())
                .ok_or(Error::Layout)?;
            self.heap_bytes = self.heap_bytes.checked_add(extra).ok_or(Error::Layout)?;
            self.capacity_bytes = self
                .capacity_bytes
                .checked_add(extra)
                .ok_or(Error::Layout)?;
            self.record = RecordPlan::Swift(adaptive);
        }
        Ok(self)
    }

    /// Pre-admit exact Block/Direct ARQ output observations. Compact ARQ and
    /// unrelated families construct no block pools or diagnostic sidecar here.
    pub fn with_reliable_output_diagnostics(mut self) -> Result<Self, Error> {
        let before = self.record.heap_bytes();
        self.record = match self.record {
            RecordPlan::Aligned(plan) => RecordPlan::Aligned(
                plan.with_reliable_output_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            RecordPlan::Packed(plan) => RecordPlan::Packed(
                plan.with_reliable_output_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            other => other,
        };
        let extra = self
            .record
            .heap_bytes()
            .checked_sub(before)
            .ok_or(Error::Layout)?;
        self.heap_bytes = self.heap_bytes.checked_add(extra).ok_or(Error::Layout)?;
        self.capacity_bytes = self
            .capacity_bytes
            .checked_add(extra)
            .ok_or(Error::Layout)?;
        Ok(self)
    }
    /// Prepay the shared Aligned/Packed ordered receiver handoff sidecar in all recovery variants.
    /// Independent connection owners remain explicitly outside this timing slice.
    pub fn with_receiver_handoff_diagnostics(mut self) -> Result<Self, Error> {
        let before = self.record.heap_bytes();
        self.record = match self.record {
            RecordPlan::Aligned(plan) => RecordPlan::Aligned(
                plan.with_receiver_handoff_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            RecordPlan::Packed(plan) => RecordPlan::Packed(
                plan.with_receiver_handoff_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            RecordPlan::AlignedCompact(plan) => RecordPlan::AlignedCompact(
                plan.with_receiver_handoff_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            RecordPlan::PackedCompact(plan) => RecordPlan::PackedCompact(
                plan.with_receiver_handoff_diagnostics()
                    .map_err(Error::Aligned)?,
            ),
            other => other,
        };
        let extra = self
            .record
            .heap_bytes()
            .checked_sub(before)
            .ok_or(Error::Layout)?;
        self.heap_bytes = self.heap_bytes.checked_add(extra).ok_or(Error::Layout)?;
        self.capacity_bytes = self
            .capacity_bytes
            .checked_add(extra)
            .ok_or(Error::Layout)?;
        Ok(self)
    }
    /// Exact full-wire directional overhead inputs.
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }
    /// Exact external native custody policy.
    pub const fn native_limits(&self) -> NativeLimits {
        self.native_limits
    }
    /// Exact optional local ingress selection, immutable for this Engine generation.
    pub fn ingress_policy(&self) -> Option<pipeline::ack_coalescing::Policy> {
        self.ingress.map(|plan| plan.policy())
    }
    /// Exact active Rolling input policy; other actual families own no such queue.
    pub fn rolling_ingress_policy(&self) -> Option<rolling_records::IngressLimits> {
        match self.record {
            RecordPlan::Rolling(plan) => plan.ingress_limits(),
            RecordPlan::Research(plan) => plan.ingress_limits(),
            _ => None,
        }
    }
    /// Exact active selected fragmentation; no unselected heaps are installed.
    pub fn fragment_policy(&self) -> Option<FragmentPolicy> {
        self.fragments.map(fragment::Plan::policy)
    }
    /// Complete actual nested heap, excluding the outer inline Engine.
    pub const fn heap_bytes(&self) -> usize {
        self.heap_bytes
    }
    /// Complete actual inline-plus-heap owner capacity.
    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }
}

impl Engine {
    /// Construct actual reserved queues and one actual reserved record owner.
    ///
    /// External packet I/O, buffers, pacing/duplex and authenticated control remain
    /// separate required owners. No allocating compatibility fallback is used.
    pub fn new_reserved(plan: Plan, limits: Limits) -> Result<Self, Error> {
        if plan.capacity_bytes > limits.capacity_bytes {
            return Err(Error::Limit {
                required: plan.capacity_bytes,
                limit: limits.capacity_bytes,
            });
        }
        let pipeline = pipeline::Pipeline::new_reserved(
            plan.pipeline.config(),
            pipeline::storage::Limits {
                capacity_bytes: plan.pipeline.capacity_bytes(),
            },
        )
        .map_err(Error::Pipeline)?;
        let ingress = plan
            .ingress
            .map(|ingress| {
                pipeline::ack_coalescing::Ingress::new(
                    ingress,
                    pipeline::ack_coalescing::Limits {
                        capacity_bytes: ingress.capacity_bytes(),
                    },
                )
                .map_err(Error::Ingress)
            })
            .transpose()?;
        let fragments = plan
            .fragments
            .map(|value| fragment::State::new(value, plan.context).map_err(Error::Fragment))
            .transpose()?;
        let native_window = plan
            .native_window
            .map(native_window::State::new)
            .transpose()
            .map_err(Error::Engine)?;
        let (native_window_bytes, native_window_allocations) = native_window
            .as_ref()
            .map(native_window::State::usage)
            .unwrap_or((0, 0));
        if native_window_bytes
            != plan
                .native_window
                .map_or(0, native_window::Plan::heap_bytes)
        {
            return Err(Error::Invariant);
        }
        let mut owner = plan.record.construct(plan.context)?;
        owner
            .enable_carrier_confirmation(&plan.configuration)
            .map_err(Error::Engine)?;
        let p = pipeline.storage_usage().ok_or(Error::Invariant)?;
        let (record_bytes, record_allocations) = owner.storage_heap().ok_or(Error::Invariant)?;
        if p.capacity_bytes != plan.pipeline.capacity_bytes()
            || record_bytes != plan.record.heap_bytes()
        {
            return Err(Error::Invariant);
        }
        let ingress_bytes = ingress
            .as_ref()
            .map_or(0, |owner| owner.usage().capacity_bytes);
        if ingress_bytes != plan.ingress.map_or(0, |plan| plan.capacity_bytes()) {
            return Err(Error::Invariant);
        }
        let (fragment_bytes, fragment_allocations) = fragments
            .as_ref()
            .map(fragment::State::usage)
            .transpose()
            .map_err(Error::Fragment)?
            .unwrap_or((0, 0));
        if fragment_bytes != plan.fragments.map_or(0, fragment::Plan::heap_bytes) {
            return Err(Error::Invariant);
        }
        let allocations = p
            .allocations
            .checked_add(record_allocations)
            .and_then(|count| count.checked_add(native_window_allocations))
            .and_then(|n| n.checked_add(fragment_allocations))
            .and_then(|count| {
                count.checked_add(
                    ingress
                        .as_ref()
                        .map_or(0, |owner| owner.usage().allocations),
                )
            })
            .ok_or(Error::Layout)?;
        let usage = Usage {
            limit_bytes: limits.capacity_bytes,
            fixed_bytes: size_of::<Self>(),
            pipeline_bytes: p.capacity_bytes,
            record_bytes,
            ingress_bytes,
            fragment_bytes,
            native_window_bytes,
            capacity_bytes: plan.capacity_bytes,
            allocations,
        };
        let mut engine = Self::assemble(
            plan.configuration,
            plan.context,
            plan.native_limits,
            plan.parameters,
            pipeline,
            owner,
            ingress,
            Some(usage),
        );
        engine.fragments = fragments;
        engine.native_window = native_window;
        if let Some(overhead) = plan.compact_feedback {
            engine
                .enable_compact_wire(overhead)
                .map_err(Error::Engine)?;
        }
        Ok(engine)
    }

    /// Actual complete retained backing, or None for explicit functional construction.
    pub const fn storage_usage(&self) -> Option<Usage> {
        self.usage
    }
}
