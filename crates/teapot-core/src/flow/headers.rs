//! Headers as an ordered list of raw name and value bytes: order, casing and
//! duplicates kept.
//!
//! Shared by the codec, the serializer, the store's header blob and the filter.
//!
//! Owner: bn-2at. The codec (bn-136) builds it while parsing a head, so bn-2at
//! should land this file early (see the merge order in `notes/m1-layout.md`).
