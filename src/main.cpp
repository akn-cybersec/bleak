#include "elf_parser.h"
#include "disassembler.h"
#include "patcher.h"
#include "rop_finder.h"
#include "cache.h"
#include "third_party/nlohmann/json.hpp"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <charconv>
#include <algorithm>
#include <cctype>
#include <limits>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <ctime>
#include <memory>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>
#include <readline/history.h>
#include <readline/readline.h>


// -----------------------------------------------------------------------------
// Terminal colors
// -----------------------------------------------------------------------------
namespace Color {
    constexpr const char* RESET  = "\033[0m";
    constexpr const char* BOLD   = "\033[1m";
    constexpr const char* DIM    = "\033[2m";
    constexpr const char* RED    = "\033[31m";
    constexpr const char* GREEN  = "\033[32m";
    constexpr const char* YELLOW = "\033[33m";
    constexpr const char* BLUE   = "\033[34m";
    constexpr const char* CYAN   = "\033[36m";
    constexpr const char* WHITE  = "\033[37m";

    // One restrained color per command family. The palette is intentionally
    // small so the interface feels active without becoming a rainbow.
    inline const char* command_color(const std::string& command) {
        if (command == "info" || command == "sections") return CYAN;
        if (command == "functions" || command == "hexdump") return BLUE;
        if (command == "strings" || command == "rop") return GREEN;
        if (command == "disas") return YELLOW;
        if (command == "xrefs" || command == "segments") return WHITE;
        if (command == "patch") return RED;
        if (command == "history") return YELLOW;
        if (command == "version") return GREEN;
        if (command == "help") return CYAN;
        return WHITE;
    }

    struct CommandGuard {
        explicit CommandGuard(const std::string& command) {
            std::cout << command_color(command);
            std::cerr << command_color(command);
        }

        ~CommandGuard() {
            std::cout << RESET;
            std::cerr << RESET;
        }
    };
}

// Stamped at build time via -DBLEAK_VERSION / -DBLEAK_BUILD_INFO in the Makefile.
// Falls back to these defaults if built without the Makefile (e.g. a raw g++ invocation),
// so `bleak --version` always prints something useful for debugging stale installs.
#ifndef BLEAK_VERSION
#define BLEAK_VERSION "dev"
#endif
#ifndef BLEAK_BUILD_INFO
#define BLEAK_BUILD_INFO "unknown-build"
#endif
#ifndef BLEAK_DECOMPILER_VERSION
#define BLEAK_DECOMPILER_VERSION "10.0.8"
#endif

// Global for signal handling
ElfParser* g_current_elf = nullptr;
CacheSession* g_cache_session = nullptr;

// History file
std::vector<std::string> command_history;
volatile sig_atomic_t readline_interrupted = 0;

// Function prototypes
// Function prototypes
void print_usage(const char* progname);
void print_version();
void print_interactive_help();
void save_history();
void load_history();
void add_to_history(const std::string& cmd);
std::string get_input();
void signal_handler(int sig);
void signal_handler(int sig);

// Command handlers (implementations)
void cmd_info(ElfParser& elf);
void cmd_functions(ElfParser& elf, bool all = false);
void cmd_strings(ElfParser& elf, size_t min_len);
bool cmd_disas(ElfParser& elf, Disassembler& dis, const std::string& target);
int cmd_decompile(ElfParser& elf, const std::string& target);
void cmd_xrefs(ElfParser& elf, Disassembler& dis, const std::string& target);
void cmd_patch(ElfParser& elf, const std::string& target, const std::string& hex_bytes);
void cmd_hexdump(ElfParser& elf, const std::string& section, size_t offset, size_t length);
void cmd_sections(ElfParser& elf);
void cmd_segments(ElfParser& elf);
void cmd_history();

void cmd_rop_find(ElfParser& elf, Disassembler& dis, const std::string& args = "");
bool cmd_rop_export(ElfParser& elf, Disassembler& dis, const std::string& gadget_addresses, const std::string& filename);

// Command handlers (implementations)
void cmd_info(ElfParser& elf) {
    ElfInfo info = elf.get_info();
    
    std::cout << "Entry point: 0x" << std::hex << info.entry_point << std::dec << "\n";
    std::cout << "Architecture: " << info.architecture << "\n";
    std::cout << "Endianness: " << info.endianness << "\n";
    std::cout << "Sections: ";
    for (size_t i = 0; i < info.sections.size() && i < 10; i++) {
        std::cout << info.sections[i];
        if (i < info.sections.size() - 1 && i < 9) std::cout << ", ";
    }
    if (info.sections.size() > 10) std::cout << "...";
    std::cout << "\n";
    
    std::cout << "Protections: ";
    std::cout << "NX: " << (info.protections.nx ? "yes" : "no") << ", ";
    std::cout << "PIE: " << (info.protections.pie ? "yes" : "no") << ", ";
    std::cout << "Canary: " << (info.protections.canary ? "yes" : "no") << ", ";
    std::cout << "RELRO: " << info.protections.relro << "\n";
}

void cmd_functions(ElfParser& elf, bool all) {
    std::vector<Symbol> functions = all ? elf.get_functions() : elf.get_user_defined_functions();
    
    if (functions.empty()) {
        std::cout << Color::YELLOW << "No functions found (binary may be stripped)" << Color::RESET << "\n";
        return;
    }
    
    for (const auto& func : functions) {
        std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') 
                  << func.address << std::dec << std::setfill(' ') 
                  << " " << func.name;
        if (func.size > 0) {
            std::cout << " (size: " << func.size << ")";
        }
        std::cout << "\n";
    }
}

void cmd_strings(ElfParser& elf, size_t min_len) {
    std::vector<std::string> strings = elf.get_strings(min_len);
    
    if (strings.empty()) {
        std::cout << Color::YELLOW << "No strings found" << Color::RESET << "\n";
        return;
    }
    
    for (const auto& str : strings) {
        std::cout << str << "\n";
    }
}

bool is_hex_address(const std::string& str) {
    if (str.length() < 3) return false;
    if (str.substr(0, 2) != "0x") return false;
    for (size_t i = 2; i < str.length(); i++) {
        if (!std::isxdigit(str[i])) return false;
    }
    return true;
}

uint64_t parse_address(const std::string& str) {
    if (str.substr(0, 2) == "0x") {
        return std::stoull(str.substr(2), nullptr, 16);
    }
    return std::stoull(str, nullptr, 16);
}

bool parse_u64(const std::string& value, uint64_t& out) {
    if (value.empty()) return false;
    int base = 10;
    size_t start = 0;
    if (value.size() >= 2 && value[0] == '0' && value[1] == 'x') {
        base = 16;
        start = 2;
    }
    if (start == value.size()) return false;

    const char* first = value.data() + start;
    const char* last = value.data() + value.size();
    auto result = std::from_chars(first, last, out, base);
    return result.ec == std::errc{} && result.ptr == last;
}

bool cmd_disas(ElfParser& elf, Disassembler& dis, const std::string& target) {
    Symbol target_func;
    bool have_target = false;
    if (is_hex_address(target)) {
        uint64_t addr = parse_address(target);
        for (const auto& function : elf.get_functions()) {
            if (function.address == addr) {
                target_func = function;
                have_target = true;
                break;
            }
        }
    } else {
        for (const auto& function : elf.get_functions()) {
            if (function.name == target) {
                target_func = function;
                have_target = true;
                break;
            }
        }
    }

    if (g_cache_session && have_target) {
        CacheEntry entry;
        if (g_cache_session->lookup(target_func.address, target_func.name, entry)) {
            std::cout << entry.output;
            return true;
        }
    }

    // Initialize disassembler
    if (!dis.init(elf.is_64bit(), elf.is_little_endian())) {
        return false;
    }

    std::ostringstream captured;
    std::streambuf* old_buffer = std::cout.rdbuf(captured.rdbuf());
    bool result = false;
    if (is_hex_address(target)) {
        uint64_t addr = parse_address(target);
        result = dis.disassemble_function(addr, elf);
    } else {
        result = dis.disassemble_function(target, elf);
    }
    std::cout.rdbuf(old_buffer);
    std::cout << captured.str();
    if (result && g_cache_session && have_target) {
        g_cache_session->store(target_func.address, target_func.name, captured.str());
    }
    return result;
}

namespace {

std::string shell_quote(const std::string& value) {
    std::string quoted = "'";
    for (char c : value) {
        if (c == '\'') quoted += "'\\''";
        else quoted += c;
    }
    quoted += "'";
    return quoted;
}

std::filesystem::path bleak_root() {
    char executable[4096];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length <= 0) return {};
    executable[length] = '\0';
    return std::filesystem::path(executable).parent_path();
}

bool run_decompiler(const std::filesystem::path& interpreter,
                   const std::filesystem::path& script,
                   const std::string& binary,
                   const std::string& target,
                   std::string& stdout_text,
                   int& exit_status) {
    std::string command = shell_quote(interpreter.string()) + " " + shell_quote(script.string()) +
                          " --binary " + shell_quote(binary) + " --function " + shell_quote(target);
    FILE* pipe = popen(command.c_str(), "r");
    if (pipe == nullptr) return false;

    char buffer[4096];
    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) stdout_text += buffer;
    exit_status = pclose(pipe);
    return true;
}

} // namespace

int cmd_decompile(ElfParser& elf, const std::string& target) {
    (void)elf;
    const char* script_env = std::getenv("BLEAK_DECOMPILE_SCRIPT");
    const char* python_env = std::getenv("BLEAK_PYTHON");
    const bool debug = std::getenv("BLEAK_DEBUG") != nullptr;
    struct DecompilerCandidate {
        std::filesystem::path interpreter;
        std::filesystem::path script;
        const char* source;
    };
    std::vector<DecompilerCandidate> candidates;

    if (script_env && *script_env && python_env && *python_env) {
        candidates.push_back({python_env, script_env, "environment"});
    } else {
        candidates.push_back({
            "/usr/lib/bleak/venv/bin/python",
            "/usr/lib/bleak/bleak_decompile.py",
            "system"
        });

        std::filesystem::path executable_root = bleak_root();
        if (executable_root != "/usr/bin" && executable_root != "/usr/local/bin") {
            candidates.push_back({
                executable_root / "python" / ".venv" / "bin" / "python",
                executable_root / "python" / "bleak_decompile.py",
                "repo"
            });
        }
    }

    if (debug) {
        std::cerr << "bleak decompile: candidates (in order):\n";
        for (size_t i = 0; i < candidates.size(); ++i) {
            std::cerr << "  [" << i << "] " << candidates[i].source
                      << ": python=" << candidates[i].interpreter
                      << ", script=" << candidates[i].script << "\n";
        }
    }

    std::filesystem::path interpreter;
    std::filesystem::path script;
    const char* selected_source = nullptr;
    for (const DecompilerCandidate& candidate : candidates) {
        if (std::filesystem::is_regular_file(candidate.interpreter) &&
            std::filesystem::is_regular_file(candidate.script)) {
            interpreter = candidate.interpreter;
            script = candidate.script;
            selected_source = candidate.source;
            break;
        }
    }

    if (selected_source == nullptr) {
        std::cerr << "Error: Decompiler backend not found. Candidates:\n";
        for (const DecompilerCandidate& candidate : candidates) {
            std::cerr << "  python=" << candidate.interpreter
                      << ", script=" << candidate.script << "\n";
        }
        return 1;
    }
    if (debug) std::cerr << "bleak decompile: using " << selected_source << " backend\n";

    constexpr const char* decompiler_version = BLEAK_DECOMPILER_VERSION;
    bool address_target = is_hex_address(target);
    uint64_t requested_address = 0;
    if (address_target) requested_address = parse_address(target);
    else {
        Symbol symbol = elf.find_symbol_by_name(target);
        if (symbol.address != 0) {
            address_target = true;
            requested_address = symbol.address;
        }
    }

    // Resolve names to their ELF symbol address so repeated name requests can
    // use the same cache entry as the equivalent address request.
    if (address_target && g_cache_session) {
        DecompileCacheEntry entry;
        if (g_cache_session->lookup_decompile(requested_address, decompiler_version, entry)) {
            std::cout << entry.output;
            return 0;
        }
    }

    std::string stdout_text;
    int exit_status = -1;
    if (!run_decompiler(interpreter, script, elf.get_filename(), target, stdout_text, exit_status)) {
        std::cerr << "Error: Could not run decompiler\n";
        return 1;
    }

    try {
        nlohmann::json result = nlohmann::json::parse(stdout_text);
        if (!result.is_object()) throw std::runtime_error("Decompiler returned non-object JSON");
        if (result.contains("error")) {
            std::cerr << "Error: " << result.at("error").get<std::string>() << "\n";
            return 1;
        }
        if (!result.contains("address") || !result.contains("function") ||
            !result.contains("decompiler_version") || !result.contains("output")) {
            throw std::runtime_error("Decompiler JSON is missing required fields");
        }

        std::string address_text = result.at("address").get<std::string>();
        uint64_t canonical_address = parse_address(address_text);
        std::string function = result.at("function").get<std::string>();
        std::string returned_version = result.at("decompiler_version").get<std::string>();
        std::string output = result.at("output").get<std::string>();
        if (returned_version != decompiler_version) {
            std::cerr << "Error: Unsupported decompiler version: " << returned_version << "\n";
            return 1;
        }
        if (g_cache_session) {
            g_cache_session->store_decompile(canonical_address, function, returned_version, output);
        }
        std::cout << output;
        return (WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0) ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: Invalid decompiler response: " << error.what() << "\n";
        return 1;
    }
}

void cmd_xrefs(ElfParser& elf, Disassembler& dis, const std::string& target) {
    if (!is_hex_address(target)) {
        std::cerr << Color::RED << "Error: Address must be in hex format (e.g., 0x401234)" << Color::RESET << "\n";
        return;
    }
    
    uint64_t addr = parse_address(target);
    
    // Initialize disassembler
    if (!dis.init(elf.is_64bit(), elf.is_little_endian())) {
        return;
    }
    
    std::vector<Xref> xrefs = dis.find_xrefs(addr, elf);
    
    if (xrefs.empty()) {
        std::cout << Color::YELLOW << "No cross-references found to 0x" << std::hex << addr << std::dec << Color::RESET << "\n";
        return;
    }
    
    for (const auto& xref : xrefs) {
        std::cout << "0x" << std::hex << xref.from << std::dec 
                  << ": " << xref.mnemonic << " " << xref.detail << "\n";
    }
}

void cmd_patch(ElfParser& elf, const std::string& target, const std::string& hex_bytes) {
    if (!is_hex_address(target)) {
        std::cerr << Color::RED << "Error: Address must be in hex format (e.g., 0x401234)" << Color::RESET << "\n";
        return;
    }
    
    uint64_t addr = parse_address(target);
    std::vector<uint8_t> bytes = Patcher::hex_to_bytes(hex_bytes);
    
    if (bytes.empty()) {
        return;
    }
    
    if (Patcher::apply_patch(elf, addr, bytes, true)) {
        std::cout << Color::GREEN << "Patched " << bytes.size() << " bytes at 0x" 
                  << std::hex << addr << std::dec << Color::RESET << "\n";
    }
}

void cmd_hexdump(ElfParser& elf, const std::string& section, size_t offset, size_t length) {
    std::vector<uint8_t> data = elf.get_section_data(section);
    if (data.empty()) {
        std::cerr << Color::RED << "Error: Section '" << section << "' not found or empty\n";
        return;
    }
    
    if (offset >= data.size()) {
        std::cerr << Color::RED << "Error: Offset " << offset << " exceeds section size " << data.size() << "\n";
        return;
    }
    
    if (offset + length > data.size()) {
        length = data.size() - offset;
    }
    
    std::cout << std::hex << std::setfill('0');
    for (size_t i = 0; i < length; i += 16) {
        std::cout << "0x" << std::setw(8) << (offset + i) << ": ";
        
        // Hex
        for (size_t j = 0; j < 16 && i + j < length; j++) {
            std::cout << std::setw(2) << (int)data[offset + i + j] << " ";
            if (j == 7) std::cout << " ";
        }
        
        // Padding
        for (size_t j = length - i; j < 16; j++) {
            std::cout << "   ";
            if (j == 7) std::cout << " ";
        }
        
        std::cout << " |";
        
        // ASCII
        for (size_t j = 0; j < 16 && i + j < length; j++) {
            char c = data[offset + i + j];
            std::cout << (isprint(c) ? c : '.');
        }
        
        std::cout << "|\n";
    }
    std::cout << std::dec << std::setfill(' ');
}

void cmd_sections(ElfParser& elf) {
    ElfInfo info = elf.get_info();
    std::cout << "Sections in binary:\n";
    for (const auto& section : info.sections) {
        Elf64_Shdr shdr;
        if (elf.get_section(section, shdr)) {
            std::cout << "  " << std::setw(20) << section 
                      << " addr=0x" << std::hex << shdr.sh_addr 
                      << " size=0x" << shdr.sh_size << std::dec
                      << " offset=0x" << std::hex << shdr.sh_offset << std::dec;
            
            if (shdr.sh_flags & SHF_EXECINSTR) {
                std::cout << " [EXEC]";
            }
            if (shdr.sh_flags & SHF_WRITE) {
                std::cout << " [WRITE]";
            }
            std::cout << "\n";
        }
    }
}

void cmd_segments(ElfParser& elf) {
    std::vector<SegmentInfo> segments = elf.get_segments();
    if (segments.empty()) {
        std::cerr << Color::YELLOW << "No program segments found" << Color::RESET << "\n";
        return;
    }
    
    std::cout << "Program segments:\n";
    std::cout << "  Type           Offset   VirtAddr   PhysAddr   FileSiz  MemSiz   Flags Align\n";
    
    for (const auto& seg : segments) {
        std::cout << "  " << std::setw(14) << seg.type_name
                  << " 0x" << std::hex << std::setw(6) << seg.offset
                  << " 0x" << std::setw(8) << seg.vaddr
                  << " 0x" << std::setw(8) << seg.paddr
                  << " 0x" << std::setw(6) << seg.filesz
                  << " 0x" << std::setw(6) << seg.memsz
                  << " " << std::setw(5) << seg.flags_str
                  << " 0x" << std::setw(4) << seg.align << std::dec << "\n";
    }
}

void cmd_history() {
    if (command_history.empty()) {
        std::cout << Color::YELLOW << "No commands in history" << Color::RESET << "\n";
        return;
    }
    
    std::cout << "Command history:\n";
    for (size_t i = 0; i < command_history.size(); i++) {
        std::cout << "  " << (i + 1) << "  " << command_history[i] << "\n";
    }
}

void print_interactive_help() {
    std::cout << "\n=== BLEAK Interactive Mode Commands ===\n"
              << "  info                              - Show ELF information\n"
              << "  functions                         - List all functions\n"
              << "  strings [min_len]                 - Print strings (default 4)\n"
              << "  disas <func|addr>                 - Disassemble function\n"
              << "  decompile <func|addr>             - Decompile function\n"
              << "  xrefs <addr>                      - Find cross-references\n"
              << "  patch <addr> <hex>                - Patch binary\n"
              << "  hexdump <section> [offset] [len]  - Hex dump section\n"
              << "  sections                          - List all sections\n"
              << "  segments                          - List program segments\n"
              << "  rop find [--pop|--syscall|--mov]  - Find ROP gadgets\n"
              << "  rop export <addrs> <file>         - Export ROP chain\n"
              << "  version                           - Show bleak version/build info\n"
              << "  help                              - Show this help\n"
              << "  history                           - Show command history\n"
              << "  !<n>                              - Repeat command n from history\n"
              << "  !!                                - Repeat last command\n"
              << "  exit / quit / Ctrl+D              - Exit bleak\n"
              << "=====================================\n\n";
}

void save_history() {
    if (!g_cache_session || !g_cache_session->available()) return;
    write_history(g_cache_session->history_path().c_str());
}

bool looks_like_history_timestamp(const std::string& line) {
    return line.size() >= 20 && line[4] == '-' && line[7] == '-' &&
           line[10] == 'T' && line[13] == ':' && line[16] == ':' && line[19] == 'Z';
}

void normalize_history_file(const std::string& path) {
    std::ifstream input(path);
    if (!input) return;

    std::vector<std::string> lines;
    std::string line;
    while (std::getline(input, line)) lines.push_back(line);
    input.close();

    std::vector<std::string> normalized;
    bool changed = false;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (!lines[i].empty() && lines[i][0] == '#') {
            normalized.push_back(lines[i]);
        } else if (looks_like_history_timestamp(lines[i])) {
            if (lines[i].size() > 20 && lines[i][20] == ' ') {
                normalized.push_back("#" + lines[i].substr(0, 20));
                normalized.push_back(lines[i].substr(21));
            } else if (i + 1 < lines.size()) {
                normalized.push_back("#" + lines[i].substr(0, 20));
                normalized.push_back(lines[++i]);
            } else {
                normalized.push_back(lines[i]);
            }
            changed = true;
        } else {
            normalized.push_back(lines[i]);
        }
    }

    if (!changed) return;
    std::ofstream output(path, std::ios::trunc);
    if (!output) return;
    for (const auto& entry : normalized) output << entry << "\n";
}

void load_history() {
    using_history();
    history_write_timestamps = 1;
    if (g_cache_session && g_cache_session->available()) {
        const std::string path = g_cache_session->history_path();
        normalize_history_file(path);
        read_history(path.c_str());
    }

    command_history.clear();
    HIST_ENTRY** entries = history_list();
    if (entries != nullptr) {
        for (size_t i = 0; entries[i] != nullptr; ++i) {
            command_history.emplace_back(entries[i]->line);
        }
    }
}

void add_to_history(const std::string& cmd) {
    if (cmd.empty()) return;
    add_history(cmd.c_str());
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_r(&timestamp, &utc);
    std::ostringstream timestamp_text;
    timestamp_text << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    const std::string history_timestamp = "#" + timestamp_text.str();
    add_history_time(history_timestamp.c_str());
    command_history.push_back(cmd);
}


std::string get_input() {
    char* line = readline("bleak> ");
    if (readline_interrupted != 0) {
        if (line != nullptr) free(line);
        return {};
    }
    if (line == nullptr) return "exit";
    std::string input(line);
    free(line);
    return input;
}

void signal_handler(int sig) {
    if (sig == SIGINT) {
        readline_interrupted = 1;
        rl_done = 1;
    }
}

bool execute_command(ElfParser& elf, const std::string& input) {
    if (input.empty()) return true;
    
    // Handle history expansion
    std::string cmd = input;
    if (input == "!!") {
        if (command_history.empty()) {
            std::cerr << Color::YELLOW << "No commands in history" << Color::RESET << "\n";
            return true;
        }
        cmd = command_history.back();
        std::cout << Color::BLUE << "Repeating: " << cmd << "\n";
    } else if (input[0] == '!') {
        try {
            size_t idx = std::stoul(input.substr(1)) - 1;
            if (idx >= command_history.size()) {
                std::cerr << Color::RED << "Invalid history index" << Color::RESET << "\n";
                return true;
            }
            cmd = command_history[idx];
            std::cout << Color::BLUE << "Repeating: " << cmd << "\n";
        } catch (...) {
            std::cerr << Color::RED << "Invalid history command" << Color::RESET << "\n";
            return true;
        }
    }
    
    // Parse command
    std::istringstream iss(cmd);
    std::string command;
    iss >> command;
    
    if (command.empty()) {
        return true;
    }

    Color::CommandGuard command_guard(command);

    if (command == "exit" || command == "quit") {
        return false;
    }
    else if (command == "help") {
        print_interactive_help();
    }
    else if (command == "version") {
        print_version();
    }
    else if (command == "info") {
        cmd_info(elf);
    }
    else if (command == "functions") {
        std::string option;
        cmd_functions(elf, (iss >> option) && option == "--all");
    }
    else if (command == "strings") {
        size_t min_len = 4;
        std::string len_str;
        if (iss >> len_str) {
            uint64_t parsed_length = 0;
            if (!parse_u64(len_str, parsed_length) ||
                parsed_length > std::numeric_limits<size_t>::max()) {
                std::cerr << "Error: Usage: strings [min_len]" << "\n";
                return true;
            }
            min_len = static_cast<size_t>(parsed_length);
        }
        cmd_strings(elf, min_len);
    }
    else if (command == "disas") {
        std::string target;
        if (!(iss >> target)) {
            std::cerr << Color::RED << "Error: Missing function name or address" << Color::RESET << "\n";
            return true;
        }
        Disassembler dis;
        cmd_disas(elf, dis, target);
    }
    else if (command == "decompile") {
        std::string target;
        if (!(iss >> target)) {
            std::cerr << Color::RED << "Error: Missing function name or address" << Color::RESET << "\n";
            return true;
        }
        cmd_decompile(elf, target);
    }
    else if (command == "xrefs") {
        std::string target;
        if (!(iss >> target)) {
            std::cerr << Color::RED << "Error: Missing target address" << Color::RESET << "\n";
            return true;
        }
        Disassembler dis;
        cmd_xrefs(elf, dis, target);
    }
    else if (command == "patch") {
        std::string target, hex_bytes;
        if (!(iss >> target >> hex_bytes)) {
            std::cerr << Color::RED << "Error: Missing address or hex bytes" << Color::RESET << "\n";
            return true;
        }
        cmd_patch(elf, target, hex_bytes);
    }
    else if (command == "hexdump") {
        std::string section;
        size_t offset = 0, length = 256;
        iss >> section;
        if (section.empty()) {
            std::cerr << Color::RED << "Error: Missing section name" << Color::RESET << "\n";
            return true;
        }
        std::string value;
        uint64_t parsed_value = 0;
        if (iss >> value) {
            if (!parse_u64(value, parsed_value) || parsed_value > std::numeric_limits<size_t>::max()) {
                std::cerr << "Error: Usage: hexdump <section> [offset] [len]" << "\n";
                return true;
            }
            offset = static_cast<size_t>(parsed_value);
            if (iss >> value) {
                if (!parse_u64(value, parsed_value) || parsed_value > std::numeric_limits<size_t>::max()) {
                    std::cerr << "Error: Usage: hexdump <section> [offset] [len]" << "\n";
                    return true;
                }
                length = static_cast<size_t>(parsed_value);
            }
        }
        cmd_hexdump(elf, section, offset, length);
    }
    else if (command == "sections") {
        cmd_sections(elf);
    }
    else if (command == "segments") {
        cmd_segments(elf);
    }
    else if (command == "rop") {
        std::string subcmd;
        iss >> subcmd;
        
        if (subcmd == "find") {
            std::string args;
            std::getline(iss, args);
            Disassembler dis;
            if (!dis.init(elf.is_64bit(), elf.is_little_endian())) {
                return true;
            }
            cmd_rop_find(elf, dis, args);
        }
        else if (subcmd == "export") {
            std::string addrs, filename;
            iss >> addrs >> filename;
            Disassembler dis;
            if (!dis.init(elf.is_64bit(), elf.is_little_endian())) {
                return true;
            }
            cmd_rop_export(elf, dis, addrs, filename);
        }
        else {
            std::cout << "ROP subcommands:\n"
                      << "  rop find [--pop|--syscall|--mov|--chain]   - Find ROP gadgets\n"
                      << "  rop export <addr1,addr2,...> <filename>   - Export chain to Python\n";
        }
    }
    else if (command == "history") {
        cmd_history();
    }
    else if (!command.empty()) {
        std::cerr << Color::RED << "Unknown command: " << command << ". Type 'help' for available commands." << Color::RESET << "\n";
    }
    
    return true;
}

void interactive_mode(ElfParser& elf, const std::string& binary_name) {
    std::cout << "\n" << Color::BOLD << Color::CYAN << "╔════════════════════════╗\n";
    std::cout << "║         BLEAK          ║\n";
    std::cout << "╚════════════════════════╝" << Color::RESET << "\n";
    std::cout << Color::BOLD << Color::BLUE << "Binary: " << Color::RESET << binary_name << "\n";
    std::cout << Color::DIM << "Type 'help' for available commands, 'exit' to quit" << Color::RESET << "\n\n";
    
    rl_initialize();
    rl_catch_signals = 0;
    struct sigaction signal_action{};
    signal_action.sa_handler = signal_handler;
    sigemptyset(&signal_action.sa_mask);
    sigaction(SIGINT, &signal_action, nullptr);
    load_history();
    g_current_elf = &elf;
    
    while (true) {
        std::string input = get_input();

        if (readline_interrupted != 0) {
            readline_interrupted = 0;
            std::cout << "\n";
            continue;
        }
        
        if (input == "exit" || input == "quit" || input.empty()) {
            std::cout << Color::GREEN << "Goodbye!" << Color::RESET << "\n";
            break;
        }
        
        if (!input.empty()) {
            add_to_history(input);
            if (g_cache_session) g_cache_session->record_command(input);
        }
        
        if (!execute_command(elf, input)) {
            break;
        }
    }

    save_history();
    g_current_elf = nullptr;
}

void print_version() {
    std::cout << Color::BOLD << Color::GREEN << "bleak " << BLEAK_VERSION << Color::RESET << " (" << BLEAK_BUILD_INFO << ")\n";
}

void print_usage(const char* progname) {
    std::cout << Color::BOLD << Color::GREEN << "Usage: " << Color::RESET << progname << " [binary] [command] [args...]\n\n"
              << "Interactive Mode:\n"
              << "  " << progname << " <binary>              - Start interactive REPL\n\n"
              << "Command Mode:\n"
              << "  " << progname << " <binary> <command> [args...]\n\n"
              << "Commands:\n"
              << "  info                          Print ELF header info and protections\n"
              << "  functions                     List all function symbols\n"
              << "  strings [min_len]             Print printable strings (default min_len=4)\n"
              << "  disas <function_name|address> Disassemble function\n"
              << "  decompile <function_name|address> Decompile function\n"
              << "  xrefs <address>               Find cross-references to address\n"
              << "  patch <address> <hex_bytes>   Patch binary at address\n"
              << "  help                          Show this help\n\n"
              << "Other flags:\n"
              << "  --version, -v                 Print version/build info and exit\n\n"
              << "Examples:\n"
              << "  " << progname << " vuln info               # Command mode\n"
              << "  " << progname << " vuln                    # Interactive mode\n"
              << "  " << progname << " vuln disas main         # Disassemble main\n"
              << "  " << progname << " vuln decompile main      # Decompile main\n"
              << "  " << progname << " --version                # Check which build is running\n";
}

void cmd_rop_find(ElfParser& elf, Disassembler& dis, const std::string& args) {
    ROPFinder rop(elf, dis);
    
    // Parse arguments
    GadgetFilter filter;
    
    if (args.find("--pop") != std::string::npos) {
        auto gadgets = rop.find_pop_ret_gadgets();
        rop.print_gadget_table(gadgets);
    } else if (args.find("--syscall") != std::string::npos) {
        auto gadgets = rop.find_syscall_gadgets();
        rop.print_gadget_table(gadgets);
    } else if (args.find("--mov") != std::string::npos) {
        auto gadgets = rop.find_mov_ret_gadgets();
        rop.print_gadget_table(gadgets);
    } else if (args.find("--chain") != std::string::npos) {
        // Build a chain
        std::vector<std::string> effects = {"pop rdi", "system"};
        auto chain = rop.build_chain(effects);
        if (chain) {
            std::cout << Color::GREEN << "[+] Built ROP chain:" << Color::RESET << "\n";
            for (const auto& gadget : chain->gadgets) {
                rop.print_gadget(gadget);
            }
            std::cout << "\n" << Color::BOLD << "Python exploit:" << Color::RESET << "\n" << rop.to_python_exploit(*chain);
        } else {
            std::cout << Color::RED << "[-] Could not build chain" << Color::RESET << "\n";
        }
    } else {
        // Default: find all gadgets
        auto gadgets = rop.find_gadgets(filter);
        rop.print_gadget_table(gadgets);
    }
}

bool cmd_rop_export(ElfParser& elf, Disassembler& dis,
                    const std::string& gadget_addresses, const std::string& filename) {
    ROPFinder rop(elf, dis);
    
    // Parse addresses from comma-separated list
    std::vector<uint64_t> addrs;
    std::stringstream ss(gadget_addresses);
    std::string addr_str;
    while (std::getline(ss, addr_str, ',')) {
        if (addr_str.substr(0, 2) == "0x") {
            uint64_t address = 0;
            if (!parse_u64(addr_str, address)) {
                std::cerr << "Error: Usage: rop export <addr1,addr2,...> <filename>" << "\n";
                return false;
            }
            addrs.push_back(address);
        }
    }
    
    if (addrs.empty()) {
        std::cerr << Color::RED << "Error: No valid addresses provided" << Color::RESET << "\n";
        return false;
    }
    
    // Build chain from addresses (would need to lookup gadgets)
    ROPChain chain;
    chain.is_valid = true;
    chain.addresses = addrs;
    chain.description = "Custom ROP chain";
    
    // Export to file
    std::ofstream file(filename);
    if (file) {
        file << rop.to_python_exploit(chain);
        std::cout << Color::GREEN << "[+] Exported ROP chain to " << filename << Color::RESET << std::endl;
    } else {
        std::cerr << Color::RED << "Error: Could not write to " << filename << Color::RESET << std::endl;
    }
    return true;
}
int main(int argc, char* argv[]) {
    // Handle --version / -v first so it works with no binary argument at all.
    // This is the fastest way to confirm which bleak binary/build is actually
    // running, e.g. when PATH has multiple installs shadowing each other.
    if (argc >= 2 && (std::string(argv[1]) == "--version" || std::string(argv[1]) == "-v")) {
        print_version();
        return 0;
    }

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    std::string binary = argv[1];
    bool interactive = (argc == 2);
    
    // Load ELF file
    ElfParser elf;
    if (!elf.load(binary)) {
        return 1;
    }

    CacheSession cache(binary, BLEAK_VERSION);
    g_cache_session = &cache;
    
    // Interactive mode
    if (interactive) {
        interactive_mode(elf, binary);
        return 0;
    }
    
    // Command mode (original functionality)
    std::string command = argv[2];
    std::string command_text = command;
    for (int i = 3; i < argc; ++i) command_text += " " + std::string(argv[i]);
    cache.record_command(command_text);
    std::unique_ptr<Color::CommandGuard> command_guard;
    if (command != "decompile") command_guard = std::make_unique<Color::CommandGuard>(command);
    
    if (command == "info") {
        cmd_info(elf);
    }
    else if (command == "functions") {
        cmd_functions(elf, argc >= 4 && std::string(argv[3]) == "--all");
    }
    else if (command == "strings") {
        size_t min_len = 4;
        if (argc >= 4) {
            uint64_t parsed_length = 0;
            if (!parse_u64(argv[3], parsed_length) ||
                parsed_length > std::numeric_limits<size_t>::max()) {
                std::cerr << "Error: Usage: strings [min_len]" << "\n";
                return 1;
            }
            min_len = static_cast<size_t>(parsed_length);
        }
        cmd_strings(elf, min_len);
    }
    else if (command == "disas") {
        if (argc < 4) {
            std::cerr << Color::RED << "Error: Missing function name or address" << Color::RESET << "\n";
            return 1;
        }
        Disassembler dis;
        cmd_disas(elf, dis, argv[3]);
    }
    else if (command == "decompile") {
        if (argc < 4) {
            std::cerr << "Error: Missing function name or address\n";
            return 1;
        }
        return cmd_decompile(elf, argv[3]);
    }
    else if (command == "rop") {
        if (argc < 4) {
            std::cerr << Color::RED << "Error: Missing ROP subcommand" << Color::RESET << "\n";
            return 1;
        }

        Disassembler dis;
        if (!dis.init(elf.is_64bit(), elf.is_little_endian())) {
            return 1;
        }

        std::string subcommand = argv[3];
        if (subcommand == "find") {
            std::string args;
            for (int i = 4; i < argc; ++i) {
                if (!args.empty()) args += " ";
                args += argv[i];
            }
            cmd_rop_find(elf, dis, args);
        }
        else if (subcommand == "export") {
            if (argc < 6) {
                std::cerr << Color::RED << "Error: Missing gadget addresses or output filename" << Color::RESET << "\n";
                return 1;
            }
            if (!cmd_rop_export(elf, dis, argv[4], argv[5])) return 1;
        }
        else {
            std::cerr << Color::RED << "Error: Unknown ROP subcommand '" << subcommand << "'" << Color::RESET << "\n";
            return 1;
        }
    }
    else if (command == "xrefs") {
        if (argc < 4) {
            std::cerr << Color::RED << "Error: Missing target address" << Color::RESET << "\n";
            return 1;
        }
        Disassembler dis;
        cmd_xrefs(elf, dis, argv[3]);
    }
    else if (command == "patch") {
        if (argc < 5) {
            std::cerr << Color::RED << "Error: Missing address or hex bytes" << Color::RESET << "\n";
            return 1;
        }
        cmd_patch(elf, argv[3], argv[4]);
    }
    else if (command == "help") {
        print_usage(argv[0]);
    }
    else if (command == "version") {
        print_version();
    }
    else {
        std::cerr << Color::RED << "Error: Unknown command '" << command << "'" << Color::RESET << "\n";
        print_usage(argv[0]);
        return 1;
    }
    
    return 0;
}
