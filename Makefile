BINARY       := gbrl-tui
GATE_BINARY  := gbrl-gate
WATCH_BINARY := gbrl-watch
BUILD_DIR    := ./bin

.PHONY: all build build-gate build-watch test bench clean run

all: build

build:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY) ./cmd/gbrl-tui
	go build -o $(BUILD_DIR)/$(GATE_BINARY) ./cmd/gbrl-gate
	go build -o $(BUILD_DIR)/$(WATCH_BINARY) ./cmd/gbrl-watch
	@echo "Built $(BUILD_DIR)/$(BINARY), $(BUILD_DIR)/$(GATE_BINARY), and $(BUILD_DIR)/$(WATCH_BINARY)"

build-gate:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(GATE_BINARY) ./cmd/gbrl-gate
	@echo "Built $(BUILD_DIR)/$(GATE_BINARY)"

build-watch:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(WATCH_BINARY) ./cmd/gbrl-watch
	@echo "Built $(BUILD_DIR)/$(WATCH_BINARY)"

test:
	go test -race -v ./internal/...

clean:
	rm -rf $(BUILD_DIR)

run: build
	sudo $(BUILD_DIR)/$(BINARY) $(ARGS)
