//! `c1-sim`: Deterministic Simulation Testing (DST) framework for C1.
//!
//! Runs real C1 production state machines (`c1-cored` authority/profile/security/compaction,
//! `c1-execd` `RegistryActor` + `handle_client` + Ed25519 `TicketVerifier`, `rpi-durable`
//! `Session` + `GatedStorage`, and `c1-proto` `ClientEndpointRouter`) inside a 100%
//! reproducible, single-seed simulated universe with zero external PRNG crates and zero
//! `Mutex`/`RwLock`.

pub mod authority_sim;
pub mod browser_sim;
pub mod core_sim;
pub mod durable_sim;
pub mod execd;
pub mod fs_crash_sim;
pub mod network;
pub mod oauth_sim;
pub mod rng;
pub mod shrink;

/// Resolves the list of simulation seeds from environment variables:
/// - `C1_SIM_SEED=<u64>` replays a single exact seed.
/// - `C1_SIM_SEEDS=<count>` overrides the default seed count.
/// - `C1_SIM_SEED_OFFSET=<u64>` shifts the starting seed index (for parallel CI/local sharding).
pub fn configured_seeds(default_count: usize) -> Vec<u64> {
    if let Ok(raw) = std::env::var("C1_SIM_SEED")
        && let Ok(seed) = raw.trim().parse::<u64>()
    {
        return vec![seed];
    }
    let count = std::env::var("C1_SIM_SEEDS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_count);
    let offset = std::env::var("C1_SIM_SEED_OFFSET")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (0..count)
        .map(|i| {
            0xC151_0000_u64
                .wrapping_add(offset)
                .wrapping_add(u64::try_from(i).unwrap_or(0))
        })
        .collect()
}
