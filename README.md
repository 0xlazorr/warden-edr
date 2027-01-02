# warden-edr

Linux endpoint detection agent and `/proc` memory anomaly hunter in Rust.

## Architecture

Scans `/proc/[pid]/maps` for unbacked `rwx` memory regions, audits `/proc/[pid]/stat` and `cmdline` for process masquerading or suspicious parentage, and runs SHA-256 file integrity monitoring (FIM) against system baselines.

## Usage

Scan active processes:
```bash
cargo run --release -- scan-processes
```

Create and verify a file integrity baseline:
```bash
cargo run --release -- fim-create --path /etc/passwd --output baseline.json
cargo run --release -- fim-verify --baseline baseline.json
```

## License

MIT License. Maintained by [0xlazorr](https://github.com/0xlazorr).
