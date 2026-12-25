# Continuous integration

The GitHub Actions workflow checks the syntax of the installation, development and container test scripts. It also checks
whitespace, Rust formatting, the build, Clippy, the tests and the distribution binaries. Another job builds the interface and
the RPM packages in the development container, and runs the tests of the interface.

## Running the checks yourself

From the root of the repository, with stable Rust, Clippy, rustfmt, Python 3 and Git installed, run each command in the development environment.

```bash
git diff --check HEAD
python3 scripts/check-rustfmt.py HEAD
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked --no-deps -- -D clippy::correctness -D clippy::suspicious
cargo test --workspace --locked
cargo build --release --locked -p aegisctl
bash tests/containers/check-cli-regressions.sh target/release/aegisctl
```

The format checker compares with the given commit. With `HEAD` it checks the local changes in files that Git already
knows; add new files to the index to include them. New files are checked whole. In existing files it reports the rustfmt
differences that affect added or modified lines. The checker writes nothing to the project.

Pull requests are compared with the target commit. Pushes use the previous commit of the event; if that reference is
not available, the parent of HEAD is used. On branches older than the checker, the format is required from the commit that
introduced it. `cargo fmt --all -- --check` shows the state of the whole project.

Clippy diagnostics in the `correctness` and `suspicious` categories fail the build. All others keep their normal level.

The CLI regression test uses a temporary user folder. It verifies the example configuration, the exit code, that values are
left out of the JSON diagnostics, and that existing reports are kept when an unknown shield is requested.
