//! Importing flows from files (plan 3.1, 6.6, 7.1).
//!
//! Imported flows have origin `import`, are written through the store writer
//! (bn-2m6) in batches with the blob write order of bn-2qj, and are never sent
//! by the import.
//!
//! Owner: bn-2p7. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod har;
