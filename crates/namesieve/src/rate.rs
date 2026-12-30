//! The arithmetic of a rate limit.

use std::time::Duration;

/// Pay `cost` from a budget that is one second of cost in each second. False if it is too much.
///
/// `paid` is the time up to which the budget is used. It can be `burst` after `now`.
pub fn pay(paid: &mut Duration, cost: Duration, burst: Duration, now: Duration) -> bool {
    let after = now.max(*paid).saturating_add(cost);
    let permitted = after <= now + burst;
    if permitted {
        *paid = after;
    }
    permitted
}
