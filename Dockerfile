# Compile on the runner's own CPU and cross-compile, so no emulation is needed.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/patchclock ./cmd/patchclock

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/patchclock /patchclock
USER 65532:65532
ENTRYPOINT ["/patchclock"]
