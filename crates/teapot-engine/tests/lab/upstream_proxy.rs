//! Lab tests of bn-24i0 (M4, notes/m4-layout.md), with a fake CONNECT
//! proxy peer: the CONNECT line names the checked IP; an off-pass target is
//! refused before the proxy is dialled; a proxy 403 fails with no retry;
//! one tunnel per target in the pool; the credential marker in no log.
