# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Regenerate templates so the image never ships stale *_templ.go files.
RUN go tool templ generate && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/waf-policy-editor ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/waf-policy-editor /waf-policy-editor
ENV ADDR=:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/waf-policy-editor"]
