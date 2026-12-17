# Releasing `dbcloak`

`dbcloak` publishes to TestPyPI and PyPI using **Trusted Publishing (OIDC)**—no long-lived API tokens are stored in GitHub Secrets.

---

## One-Time Setup (Before First Release)

1. **Create public GitHub repository:** `Pythondeveloper6/dbcloak` and push `main`.
2. **Enable GitHub Pages:**
   - Go to **Settings → Pages** → **Build and deployment → Source: GitHub Actions**.
   - Pushing to `main` automatically deploys `https://pythondeveloper6.github.io/dbcloak/` via `.github/workflows/docs.yml`.
3. **Create GitHub Environments:**
   - Go to **Settings → Environments** and create:
     - `testpypi`
     - `pypi` *(recommended: add yourself as a Required Reviewer)*
4. **Register Pending Publishers:**
   - **PyPI** (`https://pypi.org/manage/account/publishing/`):
     - PyPI Project Name: `dbcloak`
     - Owner: `Pythondeveloper6`
     - Repository: `dbcloak`
     - Workflow name: `release.yml`
     - Environment name: `pypi`
   - **TestPyPI** (`https://test.pypi.org/manage/account/publishing/`):
     - Same fields, with Environment name: `testpypi`.

---

## Cutting a Release

### Automatic release on merge to `main` (recommended)
1. Bump `__version__` in `src/dbcloak/__init__.py` and document changes in `CHANGELOG.md`.
2. Merge to `main`. Once `CI` succeeds on `main`, `.github/workflows/release.yml` automatically:
   - Checks that the bumped version is not yet on PyPI (`dev`/`rc`/`a`/`b` versions publish to TestPyPI only; final versions publish to **TestPyPI** then **PyPI**).
   - Creates the `v<version>` GitHub Release with wheel + sdist attached.
   - *(Commits to `main` that do not bump `__version__` skip publishing cleanly.)*

### Manual tag release (alternative)
1. Update `__version__` in `src/dbcloak/__init__.py` and document changes in `CHANGELOG.md`.
2. Run local gates:
   ```bash
   uv run ruff check src tests examples
   uv run ruff format --check src tests examples
   uv run mypy src
   uv run pytest --cov=dbcloak
   uv run --only-group docs mkdocs build --strict
   uv build && uvx twine check --strict dist/*
   uv run --no-project python scripts/verify_wheel.py dist/*.whl --python 3.11
   ```
3. Commit and push to `main`, wait for CI + Docs to go green.
4. Tag and push *(optional: tag `v0.1.0rc1` first to dry-run TestPyPI only; `release.yml` skips PyPI for prerelease versions)*:
   ```bash
   git tag -a v0.1.0 -m "Release v0.1.0"
   git push origin v0.1.0
   ```
5. Verify the release on `https://pypi.org/project/dbcloak/`.
