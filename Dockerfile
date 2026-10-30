# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY remote/ ./remote/
RUN CGO_ENABLED=0 GOEXPERIMENT= GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$VERSION" -o /out/ssh-sudo .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates openssh-client bash \
    && adduser -D -u 10001 app
COPY --from=build /out/ssh-sudo /usr/local/bin/ssh-sudo
USER app
WORKDIR /home/app
ENTRYPOINT ["ssh-sudo"]
CMD ["--help"]
