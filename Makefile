# make ci runs the same commands as .github/workflows/tests.yml.
# Needs the dev deps installed (pip install -r requirements-dev.txt); ruff comes from there, pinned to 0.17.6.
.PHONY: ci hooks

ci:
	uvx ruff@0.17.6 check .
	pytest tests/ -q

# Point git at the tracked .githooks/ directory (pre-push runs make ci).
hooks:
	git config core.hooksPath .githooks
