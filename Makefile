BINARY := kmt
DIST_DIR := dist

.PHONY: build test clean build-all install install-skill

build:
	go build -trimpath -o $(BINARY) ./cmd/kmt

test:
	go test -v -race ./...

install: build
	cp $(BINARY) $(HOME)/.local/bin/$(BINARY) 2>/dev/null || cp $(BINARY) /usr/local/bin/$(BINARY)

install-skill:
	mkdir -p $(HOME)/.agents/skills/keep-my-token
	cp skills/keep-my-token/SKILL.md $(HOME)/.agents/skills/keep-my-token/SKILL.md

build-all:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o $(DIST_DIR)/$(BINARY)-darwin-arm64 ./cmd/kmt
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -o $(DIST_DIR)/$(BINARY)-darwin-amd64 ./cmd/kmt
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o $(DIST_DIR)/$(BINARY)-linux-amd64 ./cmd/kmt
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -o $(DIST_DIR)/$(BINARY)-linux-arm64 ./cmd/kmt
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe ./cmd/kmt

clean:
	rm -rf $(BINARY) $(DIST_DIR)
