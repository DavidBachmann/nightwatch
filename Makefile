.PHONY: check fmt vet staticcheck test scripts shellcheck fly-validate image-check

check: fmt vet staticcheck test scripts

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

staticcheck:
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

# The simulate tests wait out real triage holds, so they need more than
# the default 10 minutes under the race detector.
test:
	go test -race -timeout 30m ./...

scripts:
	@for f in scripts/*.sh; do bash -n "$$f" || exit 1; done

# Optional: CI does not run it.
shellcheck:
	@if command -v shellcheck >/dev/null; then shellcheck scripts/*.sh; else echo "shellcheck is not installed"; fi

# Not part of check, so check never starts the fly CLI. It skips without fly.
fly-validate:
	@if ! command -v fly >/dev/null; then echo "fly is not installed; skipping fly config validate"; exit 0; fi; \
	for f in deploy/fly/*.toml; do fly config validate --strict --config "$$f" || exit 1; done

# Needs docker, so check does not run it.
image-check:
	@scripts/check-image.sh
