FROM golang:1-alpine AS builder
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY ark-proto/gen/go ./ark-proto/gen/go
COPY ark-control-plane/go.mod ark-control-plane/go.sum ./ark-control-plane/
WORKDIR /src/ark-control-plane
RUN go mod download
COPY ark-control-plane/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/apiserver ./cmd/apiserver

FROM gcr.io/distroless/static-debian12:nonroot
ENV GOMEMLIMIT=48MiB GOGC=50
COPY --from=builder /out/apiserver /apiserver
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["/apiserver"]
