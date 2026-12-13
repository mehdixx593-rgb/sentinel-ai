# Contributing

Thanks for helping improve SENTINEL AI. The project is an early defensive-monitoring research prototype.

## Before opening an issue

- Search existing issues first.
- Include the release version, Linux distribution, kernel version, Python version and exact command.
- Include a minimal redacted log or synthetic reproduction.
- Never upload a live SQLite database, trained model artifact, private baseline CSV, token, or unredacted network/process data.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Pull request expectations

- Keep changes focused and explain the security impact.
- Add tests for new behavior and regression cases.
- Preserve loopback exclusion at collection, ingestion, storage and feature boundaries.
- Do not add automatic blocking, process termination, file deletion or execution of telemetry-derived commands.
- Update README/docs when capabilities or limitations change.
- Do not claim detection performance without a reproducible evaluation on a clearly described dataset.
- Run the test suite before submitting.

## Style

Use clear type hints, small functions, descriptive names and standard-library facilities where practical. Keep the privileged sensor, if one is introduced, separate from the dashboard and ML runtime.
