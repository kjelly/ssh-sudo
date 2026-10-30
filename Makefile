.PHONY: build build-secret test vet integration

build:
	go build -buildvcs=false -o ssh-sudo .

build-secret:
	GOEXPERIMENT=runtimesecret go build -buildvcs=false -o ssh-sudo .

test:
	go test -race ./...

vet:
	go vet ./...

integration:
	docker build -t ssh-sudo-test:local testdata/sshd
	SSH_SUDO_E2E=1 go test -race -tags=integration ./...
