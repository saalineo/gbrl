BINARY       := gbrl-tui
GATE_BINARY  := gbrl-gate
WATCH_BINARY := gbrl-watch
BUILD_DIR    := ./bin

.PHONY: all build build-gate build-watch build-ebpf test bench clean run

all: build

build:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY) ./cmd/tui
	go build -o $(BUILD_DIR)/$(GATE_BINARY) ./cmd/gate
	go build -o $(BUILD_DIR)/$(WATCH_BINARY) ./cmd/watch
	@echo "Built $(BUILD_DIR)/$(BINARY), $(BUILD_DIR)/$(GATE_BINARY), and $(BUILD_DIR)/$(WATCH_BINARY)"

build-gate:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(GATE_BINARY) ./cmd/gate
	@echo "Built $(BUILD_DIR)/$(GATE_BINARY)"

build-watch:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(WATCH_BINARY) ./cmd/watch
	@echo "Built $(BUILD_DIR)/$(WATCH_BINARY)"

build-ebpf:
	@mkdir -p $(BUILD_DIR)
	clang -O2 -g -target bpf -Wall -Wextra -I/usr/include -c internal/capture/ebpf/bpf/watch.c -o $(BUILD_DIR)/watch.bpf.o
	llvm-strip -g $(BUILD_DIR)/watch.bpf.o
	@echo "Built $(BUILD_DIR)/watch.bpf.o"

test:
	go test -race -v ./internal/...

clean:
	rm -rf $(BUILD_DIR)

run: build
	sudo $(BUILD_DIR)/$(BINARY) $(ARGS)
