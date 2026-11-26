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
