//! A deliberately awkward and vulnerable local web app for end-to-end tests. It
//! must only ever listen on loopback, and nothing else in the workspace may
//! depend on it outside of tests.
