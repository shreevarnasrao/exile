//! Turn a process snapshot into actions (R1, R2, R12, R30).

use crate::model::{BlockAction, ProcessInfo};
use crate::policy::{decide_all, PolicyInput, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Minimize(u32),
    Kill(u32),
}

/// One action per blocked process. `Minimize` only when the setting is Minimize and the process has a
/// window; otherwise `Kill` (R12). Allowed processes get no action. Order: by pid.
pub fn plan(input: &PolicyInput, procs: &[ProcessInfo]) -> Vec<Action> {
    let action = input.state.settings.action;
    let verdicts = decide_all(input, procs);
    let mut out: Vec<Action> = procs
        .iter()
        .zip(verdicts)
        .filter(|(_, v)| *v == Verdict::Block)
        .map(|(p, _)| p)
        .map(|p| match (action, p.has_window) {
            (BlockAction::Minimize, true) => Action::Minimize(p.pid),
            _ => Action::Kill(p.pid),
        })
        .collect();
    out.sort_by_key(|a| match a {
        Action::Minimize(p) | Action::Kill(p) => *p,
    });
    out
}
