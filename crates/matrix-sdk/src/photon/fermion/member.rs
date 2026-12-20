//! The member side: joining a room's group from a committer's Welcome and
//! following the room's commits.
//!
//! Commits are room events, so they arrive, park and get repaired like any
//! other, and are applied only once accepted, so after their DAG parents:
//! whenever one is accepted, every commit event of the room whose base
//! epoch we hold is applied, in canonical order, to that epoch's partition:
//! on the current epoch it moves the group, on another held epoch it opens
//! (or extends) a sibling branch. Any member may commit, and every receiver
//! validates the commit at the merge point against the room state its
//! parents gave: a leaf it adds must be an eligible device of a joined or
//! invited member, a leaf it removes must not be. A commit that fails the
//! check is refused: it is merged all the same, into a tainted partition we
//! never send from, and our next commit resolves it. (In a room sequenced
//! for vanilla MLS it is followed instead, and the leaves it added are not
//! accepted.) A Welcome that beats its room's invite bundle waits for it.

use tokio::sync::Mutex;

/// What waits on group state: Welcomes for rooms we hold no DAG for yet,
/// and messages of epochs (or groups) we have not reached.
#[derive(Default)]
pub(crate) struct Parked {
    pub(super) future: Mutex<Vec<super::transport::Waiting>>,
}
