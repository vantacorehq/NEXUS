# Contributing

## Development requirements

- Rust stable toolchain (MSRV declared in `Cargo.toml`).
- Python 3.12 and Pillow 11.3.0 only when regenerating README demos.

## Local checks

```bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
```

For animated README assets:

```bash
python -m pip install Pillow==11.3.0
python tools/render_demos.py
```

## Change requirements

- Add regression tests for behavior changes and bug fixes.
- Keep policy decisions explainable with stable reason codes.
- Preserve atomicity between event persistence and evidence persistence.
- Update the API contract and threat model when trust boundaries change.
- Do not claim production guarantees that are not implemented and tested.
- Keep generated demo assets reproducible from the checked-in renderer.
