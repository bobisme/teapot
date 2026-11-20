//! The approval store outside the project (plan 8.3, 13).
//!
//! Approvals kept in the user's state directory against the project ID, an item
//! kind and the item's digest, mode 0600, so they cannot travel with a copied
//! project and lapse when the item changes.
//!
//! `is_approved`, `approve`, `revoke`; approving is refused while the policy is
//! locked. Used by map-local rules now and `scripts trust` (M3) later.
//! `browser/approval.rs` (bn-1a5) is the M1 precedent.
//!
//! Owner: bn-1f9. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
