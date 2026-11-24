//! bn-1ym2: Native HTTP/2 supplied-stream driver shared by the client and upstream roles.

// M6 (notes/m6-layout.md): ownership in each module.
pub mod client;
pub mod driver;
mod field_bytes;
pub mod raw;
pub mod upstream;

pub(crate) mod upstream_response;
