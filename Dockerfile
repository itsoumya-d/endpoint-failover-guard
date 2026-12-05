FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY guard ./guard
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -o /out/guard ./cmd/guard

FROM alpine:3.20
RUN adduser -D -u 10001 appuser
WORKDIR /app
COPY --from=builder /out/guard /usr/local/bin/guard
COPY packs ./packs
COPY testdata ./testdata
COPY sources.lock.json ./sources.lock.json
USER appuser
ENTRYPOINT ["/usr/local/bin/guard"]
