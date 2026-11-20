//! Flow diff (plan 3.2 Comparer, 5.2, 7.3).
//!
//! A structured diff of two flows' requests and responses with a stable summary
//! (`status: same|changed`, `body_similarity`, lengths, time).
//!
//! Never calls bodies equal when either is `truncated` or `interrupted`. Inputs
//! over the 20 MB decode cap compare by hash and length only.
//!
//! Owner: bn-xdq. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod body;
pub mod headers;
pub mod json;
pub mod similarity;
pub mod text;
