.PHONY: build build-secret test vet integration release-check release-build release-snapshot

GORELEASER ?= goreleaser

build:
	go build -buildvcs=false -o ssh-sudo .

build-secret:
	GOEXPERIMENT=runtimesecret go build -buildvcs=false -o ssh-sudo .

release-check:
	$(GORELEASER) check

release-build:
	$(GORELEASER) build --snapshot --clean

release-snapshot:
	$(GORELEASER) release --snapshot --clean

test:
	go test -race ./...

vet:
	go vet ./...

integration:
	docker build -t ssh-sudo-test:local testdata/sshd
	SSH_SUDO_E2E=1 go test -race -tags=integration ./...
