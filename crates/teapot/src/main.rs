//! The `teapot` binary: the `clap` front end, output formatting, `doctor` and
//! `guide`. It stays thin and calls commands through `teapot-api`. It must not
//! hold proxy, storage or protocol logic of its own.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`.

mod cli;
mod doctor;
mod errors;
mod format;
mod globals;
mod guide;
mod quickstart;
mod route;
mod schema;

fn main() {
    println!("teapot: placeholder, nothing is built yet");
}
