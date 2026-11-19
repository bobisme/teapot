# Default: list the available recipes.
default:
    @just --list

# Everything that must pass before a commit (and in CI).
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --locked

# Rewrite files in place to the canonical rustfmt style.
fmt:
    cargo fmt --all

# Install the teapot binary into ~/.cargo/bin.
install:
    cargo install --path crates/teapot --locked
