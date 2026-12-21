# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY pkg/ pkg/
COPY spec/ spec/
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/vtcp ./cmd/vtcp

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/vtcp /vtcp
USER 65532:65532
ENTRYPOINT ["/vtcp"]
