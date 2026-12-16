# Contributing to dbcloak

Contributions are welcome!

## Development Setup

```bash
git clone https://github.com/Pythondeveloper6/dbcloak.git
cd dbcloak
uv sync --group dev
```

## Running Checks

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest --cov=dbcloak
```

## Building Docs

```bash
uv run --only-group docs mkdocs build --strict
```
