# Contributing to Depveridian

Thank you for contributing to **Depveridian**.

## Development Setup

Depveridian uses Python 3.12+ and `uv`:

```bash
uv sync --locked
```

## Verification Checks

Run all checks locally before opening a pull request:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest --cov=depveridian
uv build
```

## Pull Request Guidelines

- Branch from an up-to-date `main` branch (`feat/<issue>-<short-name>`, `fix/<issue>-<short-name>`, `chore/<issue>-<short-name>`).
- Use Conventional Commits (`feat(registry): ...`, `fix(parser): ...`).
- Link the target issue using `Closes #NUMBER`.
- Never execute untrusted packages, publish synthetic packages to real registries, or include credentials in fixtures or tests.
