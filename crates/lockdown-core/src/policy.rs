//! The stricter-union decision (R1, R2, R17, R28, R10, R11, R45).

use crate::model::{Millis, Os, ProcessInfo, State};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
}

pub struct PolicyInput<'a> {
    pub state: &'a State,
    /// `None` when trusted time is unknown. Then every schedule that has not provably ended counts as
    /// enforcing (fail closed, R26, R27), except test-mode blocks past their 10-minute cap on the monotonic clock.
    pub now: Option<Millis>,
    pub boot_id: &'a str,
    pub os: Os,
    pub install_dir: &'a str,
    pub chrome_hashes: &'a [String],
}

/// Decide one process. Rules in order:
/// 1. protection off, or no enforcing schedule: Allow.
/// 2. system exempt (R45): Allow.
/// 3. Task Manager / settings app with the switch on: Block.
/// 4. Chrome not allowed in settings: Block (R28, R29).
/// 5. any enforcing blocklist matches: Block.
/// 6. some enforcing allowlist does not match: Block.
/// 7. otherwise Allow.
pub fn decide(input: &PolicyInput, p: &ProcessInfo) -> Verdict {
    let _ = (input, p);
    todo!("T08")
}

/// True when any schedule is enforcing now (for the status tab and notices).
pub fn any_enforcing(input: &PolicyInput) -> bool {
    let _ = input;
    todo!("T08")
}
