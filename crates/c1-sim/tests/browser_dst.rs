#![allow(clippy::expect_used, clippy::unwrap_used)]

use c1_sim::browser_sim::run_browser_state_simulation;
use c1_sim::configured_seeds;

#[tokio::test]
async fn deterministic_browser_session_guardrail_handoff_and_multiplayer_invariants() {
    let seeds = configured_seeds(32);
    let mut total_guardrail_blocks = 0usize;
    let mut total_mp_lockouts = 0usize;
    let mut total_handoff_locks = 0usize;
    let mut total_epoch_fences = 0usize;

    for seed in seeds {
        let r1 = run_browser_state_simulation(seed, 40)
            .await
            .expect("browser DST seed run 1");
        let r2 = run_browser_state_simulation(seed, 40)
            .await
            .expect("browser DST seed run 2");
        assert_eq!(r1, r2, "browser DST must be 100% deterministic for seed {seed}");
        total_guardrail_blocks += r1.guardrail_fail_closed_hits;
        total_mp_lockouts += r1.multiplayer_lockouts_enforced;
        total_handoff_locks += r1.handoff_locks_enforced;
        total_epoch_fences += r1.epoch_fences_verified;
    }

    assert!(total_guardrail_blocks > 0);
    assert!(total_mp_lockouts > 0);
    assert!(total_handoff_locks > 0);
    assert!(total_epoch_fences > 0);
}
