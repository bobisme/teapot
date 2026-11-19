//! Canonical form.
//!
//! Lower case, UTS 46 to `xn--` (`idna`), port split off, at most one trailing
//! dot removed; IP literals give "no name"; names that fail to parse are refused,
//! never "no name".
//!
//! Owner: bn-2mk. The `idna` choice is provisional until bn-2mk records it.
