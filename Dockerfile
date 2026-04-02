# ── Stage 1: Build ────────────────────────────────────────
FROM golang:1.22-alpine AS builder

WORKDIR /app

COPY go.mod ./
RUN go mod download || true

COPY *.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o waf-lab .

# ── Stage 2: Runtime ──────────────────────────────────────
FROM alpine:3.19

RUN apk add --no-cache iputils wget

WORKDIR /app

COPY --from=builder /app/waf-lab .
COPY frontend/ ./frontend/

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://localhost:8080/health || exit 1

CMD ["./waf-lab"]
