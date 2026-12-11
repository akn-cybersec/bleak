# Compiler and flags
CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -Isrc
DEBUG_FLAGS = -g -O0 -DDEBUG
LDFLAGS = -lcapstone -lreadline

READLINE_HEADER := $(shell printf '#include <readline/readline.h>\n' | $(CXX) -x c++ -E - >/dev/null 2>&1 && echo yes)
ifeq ($(READLINE_HEADER),)
$(error GNU readline headers not found; install the readline development package, e.g. libreadline-dev)
endif

# Versioning >_<
VERSION := $(shell cat VERSION 2>/dev/null | tr -d '[:space:]' || echo 0.0.0)
GIT_HASH := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

CXXFLAGS += -DBLEAK_VERSION=\"$(VERSION)\"
CXXFLAGS += -DBLEAK_BUILD_INFO=\"$(GIT_HASH)-$(BUILD_DATE)\"
CXXFLAGS += -DBLEAK_DECOMPILER_VERSION=\"10.0.8\"

# Target and sources
TARGET = bleak
SRC_DIR = src
BUILD_DIR = build

SOURCES = $(SRC_DIR)/main.cpp $(SRC_DIR)/cache.cpp $(SRC_DIR)/elf_parser.cpp $(SRC_DIR)/disassembler.cpp $(SRC_DIR)/patcher.cpp $(SRC_DIR)/rop_finder.cpp
OBJECTS = $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SOURCES))
HEADERS = $(SRC_DIR)/elf_parser.h $(SRC_DIR)/disassembler.h $(SRC_DIR)/patcher.h $(SRC_DIR)/rop_finder.h $(SRC_DIR)/cache.h $(SRC_DIR)/third_party/nlohmann/json.hpp

# Colors
RED = \033[0;31m
GREEN = \033[0;32m
YELLOW = \033[0;33m
BLUE = \033[0;34m
RESET = \033[0m

.PHONY: all clean debug help

# Default target
all: $(TARGET)

# Link
$(TARGET): $(OBJECTS)
	@echo "$(GREEN)[LD]$(RESET) Linking $@"
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

# Compile
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp $(HEADERS) | $(BUILD_DIR)
	@echo "$(BLUE)[CXX]$(RESET) Compiling $<"
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(SRC_DIR)/third_party/nlohmann/json.hpp:
	@echo "Missing vendored nlohmann/json header: $@" >&2
	@false

# Debug build
debug: CXXFLAGS += $(DEBUG_FLAGS)
debug: clean $(TARGET)

# Clean
clean:
	@echo "$(YELLOW)[CLEAN]$(RESET) Removing object files and binary"
	rm -rf $(BUILD_DIR) $(TARGET)

# Help
help:
	@echo "$(BLUE)╔════════════════════════════════════════════════════════╗$(RESET)"
	@echo "$(BLUE)║$(RESET)          $(GREEN)bleak Build System$(RESET)                    $(BLUE)║$(RESET)"
	@echo "$(BLUE)╚════════════════════════════════════════════════════════╝$(RESET)"
	@echo ""
	@echo "$(YELLOW)Targets:$(RESET)"
	@echo "  $(GREEN)all$(RESET)          - Build bleak (default)"
	@echo "  $(GREEN)debug$(RESET)        - Build with debug symbols"
	@echo "  $(GREEN)clean$(RESET)        - Remove build artifacts"
	@echo "  $(GREEN)help$(RESET)         - Show this help"
	@echo ""
	@echo "$(YELLOW)Examples:$(RESET)"
	@echo "  $(BLUE)make$(RESET)                 # Build bleak"
	@echo "  $(BLUE)make debug$(RESET)          # Build debug version"
	@echo "  $(BLUE)make clean$(RESET)          # Clean build artifacts"
	@echo "  $(BLUE)sudo ./scripts/install.sh$(RESET)   # Install bleak"
	@echo ""
