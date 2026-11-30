# Builds the two binaries NGCorion ships. Go 1.22 or later.
#
#   make            linux/amd64
#   make all        linux/amd64 and windows/amd64
#   make test       the unit tests (the signing vector is checked against the
#                   server's own implementation)

BINARY  := ngcorion-agent
LDFLAGS := -s -w

.PHONY: all test linux windows clean

all: linux windows

test:
	go vet ./...
	go test ./...

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY) .

windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY).exe .

clean:
	rm -rf dist
