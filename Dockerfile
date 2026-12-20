FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/gateway ./cmd/gateway && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/edge-device ./cmd/edge-device && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/zaccli ./cmd/zaccli

FROM alpine:3.20
RUN apk add --no-cache ca-certificates sqlite bash
WORKDIR /app
COPY --from=builder /out/gateway /app/gateway
COPY --from=builder /out/edge-device /app/edge-device
COPY --from=builder /out/zaccli /app/zaccli
COPY policy /app/policy
EXPOSE 8080 9090
ENTRYPOINT ["/app/gateway"]
