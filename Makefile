.PHONY: generate build run test dev docker

IMAGE ?= f5-waf-policy-editor
CONTAINER ?= nerdctl

generate:
	go tool templ generate

build: generate
	go build -o bin/waf-policy-editor ./cmd/server

run: generate
	go run ./cmd/server

test: generate
	go vet ./...
	go test ./...

# Regenerate templates on change and restart the server (http://localhost:7331 with live reload).
dev:
	go tool templ generate --watch --proxy=http://localhost:8080 --cmd="go run ./cmd/server"

docker:
	$(CONTAINER) build -t $(IMAGE) .
