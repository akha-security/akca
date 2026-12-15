# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src/engine

COPY engine/go.mod engine/go.sum ./
RUN go mod download

COPY engine/ ./
ARG COMMIT_SHA=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -trimpath \
    -ldflags="-s -w -X github.com/akha-security/akca/engine/internal/branding.CommitSHA=${COMMIT_SHA} -X github.com/akha-security/akca/engine/internal/branding.BuildDate=${BUILD_DATE}" \
    -o /out/akca ./cmd/akca && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -trimpath -ldflags="-s -w" \
    -o /out/akca-api ./cmd/akca-api && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -trimpath -ldflags="-s -w" \
    -o /out/akca-policy ./cmd/akca-policy

FROM alpine:3.21
RUN apk add --no-cache ca-certificates chromium nss freetype harfbuzz ttf-freefont && \
    adduser -D -h /home/akca akca && \
    mkdir -p /data /reports && \
    chown -R akca:akca /data /reports

COPY --from=builder /out/akca /usr/local/bin/akca
COPY --from=builder /out/akca-api /usr/local/bin/akca-api
COPY --from=builder /out/akca-policy /usr/local/bin/akca-policy

ENV CHROME_PATH=/usr/bin/chromium-browser \
    AKCA_DATA_DIR=/data

USER akca
WORKDIR /reports
ENTRYPOINT ["akca"]
CMD ["--help"]
