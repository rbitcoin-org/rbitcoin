//! BIP9 version bits (Core `versionbits.cpp`).

/// Core `VERSIONBITS_TOP_BITS`: the version prefix of a block that signals.
pub const VERSIONBITS_TOP_BITS: i32 = 0x2000_0000;
/// Core `VERSIONBITS_TOP_MASK`.
pub const VERSIONBITS_TOP_MASK: i32 = 0xE000_0000_u32 as i32;
/// Core `BIP9Deployment::NO_TIMEOUT`.
pub const NO_TIMEOUT: i64 = i64::MAX;

/// Core `VersionBitsConditionChecker::Condition`: `version` carries the BIP9
/// top bits and sets `bit`.
#[must_use]
pub const fn signals(version: i32, bit: u8) -> bool {
    version & VERSIONBITS_TOP_MASK == VERSIONBITS_TOP_BITS && (version >> bit) & 1 == 1
}

/// Core `ThresholdState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdState {
    Defined,
    Started,
    LockedIn,
    Active,
    Failed,
}

impl ThresholdState {
    /// Core `StateName`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Defined => "defined",
            Self::Started => "started",
            Self::LockedIn => "locked_in",
            Self::Active => "active",
            Self::Failed => "failed",
        }
    }
}

/// Core `BIP9Deployment::nStartTime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeploymentStart {
    /// Core `ALWAYS_ACTIVE`: the state is always ACTIVE.
    AlwaysActive,
    /// Core `NEVER_ACTIVE`: the state is always FAILED.
    NeverActive,
    /// Median time past at which signalling may start.
    Time(i64),
}

impl DeploymentStart {
    /// Core `nStartTime`, whose -1 and -2 are `ALWAYS_ACTIVE` and
    /// `NEVER_ACTIVE`.
    #[must_use]
    pub const fn from_start_time(start_time: i64) -> Self {
        match start_time {
            -1 => Self::AlwaysActive,
            -2 => Self::NeverActive,
            t => Self::Time(t),
        }
    }

    /// The inverse of [`Self::from_start_time`].
    #[must_use]
    pub const fn start_time(self) -> i64 {
        match self {
            Self::AlwaysActive => -1,
            Self::NeverActive => -2,
            Self::Time(t) => t,
        }
    }
}

/// Core `Consensus::BIP9Deployment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub bit: u8,
    pub start: DeploymentStart,
    /// Median time past at which a deployment still STARTED fails.
    pub timeout: i64,
    /// First height at which a LOCKED_IN deployment may be ACTIVE.
    pub min_activation_height: u32,
    /// Blocks per signalling period.
    pub period: u32,
    /// Signalling blocks in one period that lock the deployment in.
    pub threshold: u32,
}

impl Deployment {
    /// Core's `testdummy` on a chain where it is `NEVER_ACTIVE`.
    #[must_use]
    pub const fn never_active_testdummy(threshold: u32) -> Self {
        Self {
            bit: 28,
            start: DeploymentStart::NeverActive,
            timeout: NO_TIMEOUT,
            min_activation_height: 0,
            period: 2016,
            threshold,
        }
    }
}

/// The facts about one period's last block that decide the next period's
/// state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodEnd {
    pub height: u32,
    pub median_time_past: i64,
    /// Blocks of the period that signal the deployment's bit.
    pub signals: u32,
}

/// Core `GetStateFor`'s step from one period's state to the next, for a
/// deployment that starts at median time past `start`.
#[must_use]
pub fn next_state(
    dep: &Deployment,
    start: i64,
    state: ThresholdState,
    end: &PeriodEnd,
) -> ThresholdState {
    match state {
        ThresholdState::Defined if end.median_time_past >= start => ThresholdState::Started,
        ThresholdState::Started if end.signals >= dep.threshold => ThresholdState::LockedIn,
        ThresholdState::Started if end.median_time_past >= dep.timeout => ThresholdState::Failed,
        ThresholdState::LockedIn if end.height + 1 >= dep.min_activation_height => {
            ThresholdState::Active
        }
        other => other,
    }
}

/// Core `Consensus::DeploymentPos`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentId {
    TestDummy,
}

impl DeploymentId {
    pub const ALL: [Self; 1] = [Self::TestDummy];

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.name() == name)
    }

    /// Core `VBDeploymentInfo::name`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TestDummy => "testdummy",
        }
    }
}

/// One [`Deployment`] per [`DeploymentId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployments([Deployment; DeploymentId::ALL.len()]);

impl Deployments {
    #[must_use]
    pub const fn new(testdummy: Deployment) -> Self {
        Self([testdummy])
    }

    #[must_use]
    pub const fn get(&self, id: DeploymentId) -> &Deployment {
        &self.0[id as usize]
    }

    pub const fn get_mut(&mut self, id: DeploymentId) -> &mut Deployment {
        &mut self.0[id as usize]
    }
}

/// One Core `-vbparams=deployment:start:end[:min_activation_height]` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionBitsParams {
    pub id: DeploymentId,
    pub start: DeploymentStart,
    pub timeout: i64,
    pub min_activation_height: u32,
}

impl VersionBitsParams {
    /// Core `HandleDeploymentArgs`, with its error strings.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if !(3..=4).contains(&parts.len()) {
            return Err("Version bits parameters malformed, expecting \
                        deployment:start:end[:min_activation_height]"
                .into());
        }
        let start = core_integer::<i64>(parts[1])
            .ok_or_else(|| format!("Invalid nStartTime ({})", parts[1]))?;
        let timeout = core_integer::<i64>(parts[2])
            .ok_or_else(|| format!("Invalid nTimeout ({})", parts[2]))?;
        let min_activation_height = match parts.get(3) {
            Some(h) => core_integer::<u32>(h)
                .ok_or_else(|| format!("Invalid min_activation_height ({h})"))?,
            None => 0,
        };
        let id = DeploymentId::from_name(parts[0])
            .ok_or_else(|| format!("Invalid deployment ({})", parts[0]))?;
        Ok(Self {
            id,
            start: DeploymentStart::from_start_time(start),
            timeout,
            min_activation_height,
        })
    }
}

/// Core `ToIntegral`: no leading `+`.
fn core_integer<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.starts_with('+') {
        return None;
    }
    s.parse().ok()
}
