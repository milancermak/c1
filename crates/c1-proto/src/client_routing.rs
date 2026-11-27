use std::collections::{BTreeMap, BTreeSet};

use crate::core::{MovedTarget, ProjectSummary};

/// Routing decision produced when a Client receives `C1Response::ProjectMoved`
/// or syncs a `ProjectSummary` directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectDecision {
    /// Follow the redirect to a strictly newer (or first-seen) reachable Core endpoint.
    Follow {
        endpoint: String,
        owner_id: String,
        epoch: u64,
    },
    /// Destination is unreachable; stay on the fenced copy in read-only mode.
    ReadOnlyUnreachable {
        target_endpoint: String,
        owner_id: String,
        epoch: u64,
    },
    /// Ignore stale or cyclic redirects so an offline/stale Core can never pull a Client backward.
    Ignore { reason: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub owner_id: String,
    pub endpoint: String,
    pub epoch: u64,
}

/// Pure monotonic-epoch Client endpoint router shared by `client/data` and `c1-sim`.
///
/// Guarantees:
/// - Never regresses a `project_id` to a lower `epoch`.
/// - Breaks redirect loops within a single resolution attempt (`max_hops` + visited set).
/// - Surfaces `ReadOnlyUnreachable` honestly when the destination Core cannot be reached.
#[derive(Debug, Default, Clone)]
pub struct ClientEndpointRouter {
    routes: BTreeMap<String, RouteEntry>,
}

impl ClientEndpointRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route_for(&self, project_id: &str) -> Option<&RouteEntry> {
        self.routes.get(project_id)
    }

    pub fn observe_summary(&mut self, summary: &ProjectSummary) -> bool {
        let should_update = match self.routes.get(&summary.project_id) {
            None => true,
            Some(cur) => {
                summary.epoch > cur.epoch
                    || (summary.epoch == cur.epoch && summary.owner_id > cur.owner_id)
            }
        };
        if should_update {
            self.routes.insert(
                summary.project_id.clone(),
                RouteEntry {
                    owner_id: summary.owner_id.clone(),
                    endpoint: summary.owner_socket.clone(),
                    epoch: summary.epoch,
                },
            );
        }
        should_update
    }

    pub fn decide_redirect<F>(
        &mut self,
        project_id: &str,
        current_endpoint: &str,
        moved_to: &MovedTarget,
        visited_endpoints: &mut BTreeSet<String>,
        is_reachable: F,
    ) -> RedirectDecision
    where
        F: FnOnce(&str) -> bool,
    {
        if moved_to.socket.is_empty() || moved_to.socket == current_endpoint {
            return RedirectDecision::Ignore {
                reason: "self_or_empty_target",
            };
        }
        if let Some(existing) = self.routes.get(project_id)
            && moved_to.epoch < existing.epoch
        {
            return RedirectDecision::Ignore {
                reason: "stale_epoch",
            };
        }
        if visited_endpoints.contains(&moved_to.socket) {
            return RedirectDecision::Ignore {
                reason: "redirect_cycle",
            };
        }

        // Record the higher epoch regardless of reachability so a stale Core can never
        // overwrite our directory knowledge while the new owner is temporarily offline.
        self.routes.insert(
            project_id.to_owned(),
            RouteEntry {
                owner_id: moved_to.owner_id.clone(),
                endpoint: moved_to.socket.clone(),
                epoch: moved_to.epoch,
            },
        );

        if is_reachable(&moved_to.socket) {
            visited_endpoints.insert(moved_to.socket.clone());
            RedirectDecision::Follow {
                endpoint: moved_to.socket.clone(),
                owner_id: moved_to.owner_id.clone(),
                epoch: moved_to.epoch,
            }
        } else {
            RedirectDecision::ReadOnlyUnreachable {
                target_endpoint: moved_to.socket.clone(),
                owner_id: moved_to.owner_id.clone(),
                epoch: moved_to.epoch,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn summary(project_id: &str, owner_id: &str, socket: &str, epoch: u64) -> ProjectSummary {
        ProjectSummary {
            project_id: project_id.to_owned(),
            name: "Demo".to_owned(),
            workspace_path: "/ws".to_owned(),
            owner_id: owner_id.to_owned(),
            owner_socket: socket.to_owned(),
            epoch,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn observe_summary_is_monotonic_with_deterministic_equal_epoch_tiebreak() {
        let mut router = ClientEndpointRouter::new();
        assert!(router.route_for("p1").is_none());

        assert!(router.observe_summary(&summary("p1", "core-b", "sim://b", 2)));
        assert_eq!(router.route_for("p1").unwrap().epoch, 2);
        assert_eq!(router.route_for("p1").unwrap().owner_id, "core-b");

        // Strictly older epoch is ignored.
        assert!(!router.observe_summary(&summary("p1", "core-z", "sim://z", 1)));
        assert_eq!(router.route_for("p1").unwrap().owner_id, "core-b");

        // Same epoch + same or lower owner_id is ignored.
        assert!(!router.observe_summary(&summary("p1", "core-b", "sim://b", 2)));
        assert!(!router.observe_summary(&summary("p1", "core-a", "sim://a", 2)));

        // Same epoch + higher owner_id wins deterministically.
        assert!(router.observe_summary(&summary("p1", "core-c", "sim://c", 2)));
        assert_eq!(router.route_for("p1").unwrap().owner_id, "core-c");

        // Higher epoch always wins even with lower owner_id.
        assert!(router.observe_summary(&summary("p1", "core-a", "sim://a", 3)));
        assert_eq!(router.route_for("p1").unwrap().epoch, 3);
        assert_eq!(router.route_for("p1").unwrap().owner_id, "core-a");
    }

    #[test]
    fn decide_redirect_blocks_self_empty_stale_and_cycles_and_records_unreachable() {
        let mut router = ClientEndpointRouter::new();
        let mut visited = BTreeSet::from(["sim://a".to_owned()]);

        // Empty or self target -> Ignore.
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://a",
                &MovedTarget {
                    owner_id: "b".to_owned(),
                    socket: String::new(),
                    epoch: 2,
                },
                &mut visited,
                |_| true,
            ),
            RedirectDecision::Ignore {
                reason: "self_or_empty_target"
            }
        );
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://a",
                &MovedTarget {
                    owner_id: "a".to_owned(),
                    socket: "sim://a".to_owned(),
                    epoch: 2,
                },
                &mut visited,
                |_| true,
            ),
            RedirectDecision::Ignore {
                reason: "self_or_empty_target"
            }
        );

        // Reachable move to sim://b at epoch 3 -> Follow & record route.
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://a",
                &MovedTarget {
                    owner_id: "b".to_owned(),
                    socket: "sim://b".to_owned(),
                    epoch: 3,
                },
                &mut visited,
                |ep| ep == "sim://b",
            ),
            RedirectDecision::Follow {
                endpoint: "sim://b".to_owned(),
                owner_id: "b".to_owned(),
                epoch: 3,
            }
        );
        assert_eq!(router.route_for("p1").unwrap().epoch, 3);

        // Equal epoch to new reachable peer is permitted (break-glass tie-break redirect).
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://b",
                &MovedTarget {
                    owner_id: "c".to_owned(),
                    socket: "sim://c".to_owned(),
                    epoch: 3,
                },
                &mut visited,
                |_| true,
            ),
            RedirectDecision::Follow {
                endpoint: "sim://c".to_owned(),
                owner_id: "c".to_owned(),
                epoch: 3,
            }
        );

        // Strictly stale epoch (< 3) -> Ignore.
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://c",
                &MovedTarget {
                    owner_id: "d".to_owned(),
                    socket: "sim://d".to_owned(),
                    epoch: 2,
                },
                &mut visited,
                |_| true,
            ),
            RedirectDecision::Ignore {
                reason: "stale_epoch"
            }
        );

        // Already-visited endpoint -> cycle guard.
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://c",
                &MovedTarget {
                    owner_id: "a".to_owned(),
                    socket: "sim://a".to_owned(),
                    epoch: 4,
                },
                &mut visited,
                |_| true,
            ),
            RedirectDecision::Ignore {
                reason: "redirect_cycle"
            }
        );

        // Unreachable higher epoch -> ReadOnlyUnreachable, still updates known route epoch.
        assert_eq!(
            router.decide_redirect(
                "p1",
                "sim://c",
                &MovedTarget {
                    owner_id: "d".to_owned(),
                    socket: "sim://d".to_owned(),
                    epoch: 5,
                },
                &mut visited,
                |_| false,
            ),
            RedirectDecision::ReadOnlyUnreachable {
                target_endpoint: "sim://d".to_owned(),
                owner_id: "d".to_owned(),
                epoch: 5,
            }
        );
        assert_eq!(router.route_for("p1").unwrap().epoch, 5);
    }
}
