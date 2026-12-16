// SPDX-License-Identifier: GPL-2.0-only
//! Compare complete alternatives for one density. Keep only scalar totals,
//! never a second copy of the assignments or a map of target blocks.
use super::Strategy;
use crate::{
    inventory::mapping::{Evaluation, Metrics},
    journal::{Fit, Work},
};
use std::cmp::Reverse;

struct Plan {
    strategy: Strategy,
    policy: &'static str,
    work: Work,
    reserved: u64,
    spare: u64,
    locality: Metrics,
}

#[derive(Default)]
pub(crate) struct Comparison {
    evaluated: usize,
    plans: Vec<Plan>,
}

#[derive(Clone, Copy)]
enum Goal {
    Writes,
    Journal,
    Moves,
    Locality,
}

impl Goal {
    fn name(self) -> &'static str {
        match self {
            Self::Writes => "writes",
            Self::Journal => "journal",
            Self::Moves => "moves",
            Self::Locality => "locality",
        }
    }

    fn value(self, p: &Plan) -> u128 {
        match self {
            Self::Writes => p.work.writes.into(),
            Self::Journal => p.reserved.into(),
            Self::Moves => p.work.moves.into(),
            // Identical object population within one density. Compare the
            // exact fixed-point totals, even if the printed means coincide.
            Self::Locality => p.locality.score,
        }
    }
}

impl Comparison {
    pub(super) fn add(&mut self, strategy: Strategy, policy: &'static str, plan: Evaluation) {
        self.evaluated += 1;
        if let Fit::Fits {
            work,
            reserved,
            spare,
        } = plan.fit
        {
            self.plans.push(Plan {
                strategy,
                policy,
                work,
                reserved,
                spare,
                locality: plan.locality,
            });
        }
    }

    fn winner(&self, goal: Goal) -> Option<usize> {
        self.plans
            .iter()
            .enumerate()
            .filter(|(_, p)| !matches!(goal, Goal::Locality) || p.locality.objects() != 0)
            .min_by_key(|(_, p)| {
                (
                    goal.value(p),
                    p.work.writes,
                    p.reserved,
                    p.work.moves,
                    p.locality.score,
                    p.work.undo,
                    Reverse(p.spare),
                    p.policy != "hybrid",
                )
            })
            .map(|(i, _)| i)
    }

    pub(crate) fn report(&self, ipg: u32, growth: bool) -> crate::Result<()> {
        let reason = if !growth {
            Some("target_counter")
        } else if self.evaluated == 0 {
            Some("no_placement")
        } else if self.plans.is_empty() {
            Some("no_journal")
        } else {
            None
        };
        if let Some(reason) = reason {
            reportln!("recommendation=none ipg={ipg} reason={reason}")?;
            return Ok(());
        }
        let mut winners: Vec<(usize, Vec<&str>)> = Vec::new();
        for goal in [Goal::Writes, Goal::Journal, Goal::Moves, Goal::Locality] {
            if let Some(i) = self.winner(goal) {
                if let Some((_, names)) = winners.iter_mut().find(|(j, _)| *j == i) {
                    names.push(goal.name());
                } else {
                    winners.push((i, vec![goal.name()]));
                }
            }
        }
        // The first row always minimizes W. All signed deltas use this row.
        let base = &self.plans[winners[0].0];
        let delta = |a: u64, b: u64| i128::from(a) - i128::from(b);
        for (i, goals) in winners {
            let p = &self.plans[i];
            reportln!(
                "recommendation=selected ipg={ipg} strategy={} policy={} goals={} eligible={} evaluated={} write_blocks={} undo_blocks={} reserved_blocks={} spare_blocks={} total_moves={} {} delta_write_blocks={} delta_reserved_blocks={} delta_moves={} delta_mean_s={}",
                p.strategy.name(),
                p.policy,
                goals.join(","),
                self.plans.len(),
                self.evaluated,
                p.work.writes,
                p.work.undo,
                p.reserved,
                p.spare,
                p.work.moves,
                p.locality.means(),
                delta(p.work.writes, base.work.writes),
                delta(p.reserved, base.reserved),
                delta(p.work.moves, base.work.moves),
                p.locality.delta_mean_s(&base.locality),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evaluated(writes: u64, reserved: u64, moves: u64) -> Evaluation {
        Evaluation {
            fit: Fit::Fits {
                work: Work {
                    writes,
                    undo: writes,
                    moves,
                },
                reserved,
                spare: 1,
            },
            locality: Metrics::default(),
        }
    }

    #[test]
    fn failed_attempts_and_empty_samples() {
        let mut c = Comparison::default();
        for fit in [
            Fit::Other,
            Fit::Retry {
                reason: "capacity",
                map_blocks: 2,
            },
        ] {
            c.add(
                Strategy::Preserve,
                "hybrid",
                Evaluation {
                    fit,
                    locality: Metrics::default(),
                },
            );
        }
        assert_eq!(c.winner(Goal::Writes), None);
        c.add(Strategy::Compact, "full", evaluated(10, 100, 7));
        assert_eq!(c.evaluated, 3);
        assert_eq!(c.winner(Goal::Moves), Some(0));
        assert_eq!(c.winner(Goal::Locality), None);
    }

    #[test]
    fn goals_are_independent_and_ties_prefer_hybrid_then_first_layout() {
        let mut c = Comparison::default();
        c.add(Strategy::Anchor, "full", evaluated(8, 120, 3));
        c.add(Strategy::Preserve, "hybrid", evaluated(8, 120, 3));
        c.add(Strategy::Separate, "hybrid", evaluated(8, 120, 3));
        c.add(Strategy::Compact, "full", evaluated(9, 110, 4));
        c.add(Strategy::CompactSeparate, "hybrid", evaluated(10, 130, 2));
        assert_eq!(c.winner(Goal::Writes), Some(1));
        assert_eq!(c.winner(Goal::Journal), Some(3));
        assert_eq!(c.winner(Goal::Moves), Some(4));
    }
}
