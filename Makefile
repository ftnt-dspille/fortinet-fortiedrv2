# make ci runs the same commands as .github/workflows/tests.yml.
# Needs the dev deps installed (pip install -r requirements-dev.txt); ruff comes from there, pinned to 0.17.6.
.PHONY: ci hooks

ci:
	uvx ruff@0.17.6 check .
	pytest tests/ -q

# Copy .githooks/pre-push into the repo's shared hooks dir (pre-push runs make ci).
hooks: ## Copy the pre-push gate into this repo's shared hooks dir (never the global one)
	@src=.githooks/pre-push; \
	g_raw="$$(git config --global core.hooksPath || true)"; \
	case "$$g_raw" in "~"*) g="$$HOME$${g_raw#\~}";; *) g="$$g_raw";; esac; \
	d="$$(git rev-parse --path-format=absolute --git-common-dir)/hooks"; \
	if [ -n "$$g" ] && { [ "$$d" = "$$g" ] || { [ -d "$$g" ] && [ -d "$$d" ] && [ "$$(cd "$$g" && pwd -P)" = "$$(cd "$$d" && pwd -P)" ]; }; }; then \
		echo "hooks: refusing: $$d is the global core.hooksPath ($$g); this target never writes there" >&2; exit 1; fi; \
	mkdir -p "$$d" && \
	if [ -e "$$d/pre-push" ] && ! cmp -s "$$src" "$$d/pre-push"; then mv "$$d/pre-push" "$$d/pre-push.previous" && echo "hooks: existing pre-push kept as $$d/pre-push.previous"; fi; \
	cp "$$src" "$$d/pre-push" && chmod +x "$$d/pre-push" && echo "pre-push hook installed: $$d/pre-push"
