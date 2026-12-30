#include "elf_parser.h"
#include "disassembler.h"
#include "patcher.h"
#include "rop_finder.h"
#include "cache.h"
#include "version.h"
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
    constexpr const char* GOOD   = GREEN;
    constexpr const char* WARN   = YELLOW;
    constexpr const char* BAD    = RED;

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
        return nullptr;
    }

    struct CommandGuard {
        bool colored;

        explicit CommandGuard(const std::string& command, bool use_color) {
            const char* color = command_color(command);
            colored = use_color && color != nullptr;
            if (colored) {
                std::cout << color;
            }
        }

        ~CommandGuard() {
            if (colored) {
                std::cout << RESET;
            }
        }
    };
}

// Global for signal handling
ElfParser* g_current_elf = nullptr;
CacheSession* g_cache_session = nullptr;
bool g_error_use_color = false;

template <typename... Args>
void report_error(const Args&... args) {
    if (g_error_use_color) std::cerr << Color::BOLD << Color::RED;
    std::cerr << "error: ";
    (std::cerr << ... << args);
    if (g_error_use_color) std::cerr << Color::RESET;
    std::cerr << "\n";
}

// History file
std::vector<std::string> command_history;
volatile sig_atomic_t readline_interrupted = 0;

struct ReplCommand {
    const char* name;
    const char* description;
};

constexpr ReplCommand REPL_COMMANDS[] = {
    {"info", "Show ELF header information and protections"},
    {"functions", "List function symbols"},
    {"sections", "List ELF sections"},
    {"segments", "List program segments"},
    {"strings", "Print printable strings"},
    {"disas", "Disassemble a function"},
    {"decompile", "Decompile a function"},
    {"xrefs", "Find cross-references to an address"},
    {"hexdump", "Hex dump a section"},
    {"patch", "Patch bytes at an address"},
    {"rop", "Find or export ROP gadgets"},
    {"history", "Show command history"},
    {"version", "Show version and build information"},
    {"help", "Show this help"},
    {"exit", "Exit bleak"},
    {"quit", "Exit bleak"}
};
constexpr size_t REPL_COMMAND_COUNT = sizeof(REPL_COMMANDS) / sizeof(REPL_COMMANDS[0]);

// Function prototypes
// Function prototypes
void print_usage(bool use_color);
void print_version(bool use_color);
void print_interactive_help(bool use_color);
bool print_command_help(const std::string& command, bool use_color);
void save_history();
void load_history();
void add_to_history(const std::string& cmd);
std::string get_input(bool color_prompt);
char* repl_command_generator(const char* text, int state);
char** repl_attempted_completion(const char* text, int start, int end);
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
    const bool use_color = isatty(STDOUT_FILENO) && std::getenv("NO_COLOR") == nullptr;
    ElfInfo info = elf.get_info();

    auto heading = [use_color](const char* text) {
        if (use_color) std::cout << Color::BOLD;
        std::cout << text;
        if (use_color) std::cout << Color::RESET;
        std::cout << "\n";
    };

    heading("Header");
    std::cout << std::left << std::setw(13) << "entry point"
              << "0x" << std::hex << info.entry_point << std::dec << "\n";
    std::cout << std::left << std::setw(13) << "architecture" << info.architecture << "\n";
    std::cout << std::left << std::setw(13) << "endianness" << info.endianness << "\n";

    heading("Sections");
    constexpr size_t section_limit = 10;
    constexpr size_t section_label_width = 9;
    for (size_t i = 0; i < info.sections.size() && i < section_limit; i++) {
        std::cout << std::left << std::setw(section_label_width) << "section"
                  << info.sections[i] << "\n";
    }
    if (info.sections.size() > section_limit) {
        std::cout << std::left << std::setw(section_label_width) << "section"
                  << "(+" << info.sections.size() - section_limit << " more)\n";
    }

    heading("Protections");
    auto protection_value = [use_color](const char* label, const std::string& value, const char* color) {
        std::cout << std::left << std::setw(8) << label;
        if (use_color) std::cout << color;
        std::cout << value;
        if (use_color) std::cout << Color::RESET;
        std::cout << "\n";
    };
    protection_value("nx", info.protections.nx ? "yes" : "no",
                     info.protections.nx ? Color::GOOD : Color::BAD);
    protection_value("pie", info.protections.pie ? "yes" : "no",
                     info.protections.pie ? Color::GOOD : Color::BAD);
    protection_value("canary", info.protections.canary ? "yes" : "no",
                     info.protections.canary ? Color::GOOD : Color::BAD);
    const char* relro_color = info.protections.relro == "full" ? Color::GOOD :
                              info.protections.relro == "partial" ? Color::WARN : Color::BAD;
    protection_value("relro", info.protections.relro, relro_color);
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
        report_error("decompiler backend not found. candidates:");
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
        report_error("could not run decompiler");
        return 1;
    }

    try {
        nlohmann::json result = nlohmann::json::parse(stdout_text);
        if (!result.is_object()) throw std::runtime_error("Decompiler returned non-object JSON");
        if (result.contains("error")) {
            report_error(result.at("error").get<std::string>());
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
            report_error("unsupported decompiler version: ", returned_version);
            return 1;
        }
        if (g_cache_session) {
            g_cache_session->store_decompile(canonical_address, function, returned_version, output);
        }
        std::cout << output;
        return (WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0) ? 0 : 1;
    } catch (const std::exception& error) {
        report_error("invalid decompiler response: ", error.what());
        return 1;
    }
}

void cmd_xrefs(ElfParser& elf, Disassembler& dis, const std::string& target) {
    if (!is_hex_address(target)) {
        report_error("address must be in hex format (e.g., 0x401234)");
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
        report_error("address must be in hex format (e.g., 0x401234)");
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
        report_error("section '", section, "' not found or empty");
        return;
    }
    
    if (offset >= data.size()) {
        report_error("offset ", offset, " exceeds section size ", data.size());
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
        report_error("no program segments found");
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

void print_help_heading(const char* heading, bool use_color) {
    if (use_color) std::cout << Color::BOLD;
    std::cout << heading;
    if (use_color) std::cout << Color::RESET;
    std::cout << "\n";
}

void print_help_body(bool use_color) {
    const size_t command_width = 11;
    print_help_heading("Commands:", use_color);
    for (const ReplCommand& command : REPL_COMMANDS) {
        std::cout << "  " << std::left << std::setw(command_width) << command.name
                  << command.description << "\n";
    }

    std::cout << "\n";
    print_help_heading("Options:", use_color);
    const size_t option_width = 14;
    std::cout << "  " << std::left << std::setw(option_width) << "-h, --help"
              << "Show this help" << "\n"
              << "  " << std::left << std::setw(option_width) << "-v, --version"
              << "Show version and build information" << "\n\n"
              << "Run 'bleak <command> --help' for command options.\n";
    std::cout << std::right;
}

void print_interactive_help(bool use_color) {
    std::cout << "\n";
    print_help_body(use_color);
    std::cout << "\n";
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

char* repl_command_generator(const char* text, int state) {
    static size_t index;
    static size_t prefix_length;

    if (state == 0) {
        index = 0;
        prefix_length = std::strlen(text);
    }

    while (index < REPL_COMMAND_COUNT) {
        const char* command = REPL_COMMANDS[index++].name;
        if (std::strncmp(command, text, prefix_length) == 0) {
            return strdup(command);
        }
    }
    return nullptr;
}

char** no_repl_completion() {
    return static_cast<char**>(calloc(1, sizeof(char*)));
}

char** repl_attempted_completion(const char* text, int start, int end) {
    (void)end;
    if (start != 0 || text == nullptr || text[0] == '\0') return no_repl_completion();
    return rl_completion_matches(text, repl_command_generator);
}


std::string get_input(bool color_prompt) {
    const char* prompt = color_prompt
        ? "\001\033[1;34m\002bleak> \001\033[0m\002"
        : "bleak> ";
    char* line = readline(prompt);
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

bool execute_command(ElfParser& elf, const std::string& input, bool use_color) {
    if (input.empty()) return true;
    
    // Handle history expansion
    std::string cmd = input;
    if (input == "!!") {
        if (command_history.empty()) {
            report_error("no commands in history");
            return true;
        }
        cmd = command_history.back();
        std::cout << Color::BLUE << "Repeating: " << cmd << "\n";
    } else if (input[0] == '!') {
        try {
            size_t idx = std::stoul(input.substr(1)) - 1;
            if (idx >= command_history.size()) {
                report_error("invalid history index");
                return true;
            }
            cmd = command_history[idx];
            std::cout << Color::BLUE << "Repeating: " << cmd << "\n";
        } catch (...) {
            report_error("invalid history command");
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

    std::unique_ptr<Color::CommandGuard> command_guard;
    if (command != "info" && command != "help") command_guard = std::make_unique<Color::CommandGuard>(command, use_color);

    if (command == "exit" || command == "quit") {
        return false;
    }
    else if (command == "help") {
        print_interactive_help(use_color);
    }
    else if (command == "version") {
        print_version(use_color);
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
                report_error("usage: strings [min_len]");
                return true;
            }
            min_len = static_cast<size_t>(parsed_length);
        }
        cmd_strings(elf, min_len);
    }
    else if (command == "disas") {
        std::string target;
        if (!(iss >> target)) {
            report_error("missing function name or address");
            return true;
        }
        Disassembler dis;
        cmd_disas(elf, dis, target);
    }
    else if (command == "decompile") {
        std::string target;
        if (!(iss >> target)) {
            report_error("missing function name or address");
            return true;
        }
        cmd_decompile(elf, target);
    }
    else if (command == "xrefs") {
        std::string target;
        if (!(iss >> target)) {
            report_error("missing target address");
            return true;
        }
        Disassembler dis;
        cmd_xrefs(elf, dis, target);
    }
    else if (command == "patch") {
        std::string target, hex_bytes;
        if (!(iss >> target >> hex_bytes)) {
            report_error("missing address or hex bytes");
            return true;
        }
        cmd_patch(elf, target, hex_bytes);
    }
    else if (command == "hexdump") {
        std::string section;
        size_t offset = 0, length = 256;
        iss >> section;
        if (section.empty()) {
            report_error("missing section name");
            return true;
        }
        std::string value;
        uint64_t parsed_value = 0;
        if (iss >> value) {
            if (!parse_u64(value, parsed_value) || parsed_value > std::numeric_limits<size_t>::max()) {
                report_error("usage: hexdump <section> [offset] [len]");
                return true;
            }
            offset = static_cast<size_t>(parsed_value);
            if (iss >> value) {
                if (!parse_u64(value, parsed_value) || parsed_value > std::numeric_limits<size_t>::max()) {
                    report_error("usage: hexdump <section> [offset] [len]");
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
        report_error("unknown command: ", command, ". type 'help' for available commands");
    }
    
    return true;
}

void interactive_mode(ElfParser& elf, const std::string& binary_name,
                      bool use_color, bool color_prompt) {

    ElfInfo startup_info = elf.get_info();
    std::string status;
    auto add_status = [&status](const std::string& item) {
        if (!status.empty()) status += ", ";
        status += item;
    };
    if (!startup_info.architecture.empty()) add_status(startup_info.architecture);
    add_status(startup_info.protections.pie ? "pie" : "no pie");
    if (!startup_info.protections.relro.empty()) {
        add_status("relro " + startup_info.protections.relro);
    }

    std::cout << "\n";
    print_version(use_color);
    std::cout << "target: " << binary_name << "\n";
    std::cout << status << "\n";
    if (color_prompt) std::cout << Color::DIM;
    std::cout << "type help, or exit to quit";
    if (color_prompt) std::cout << Color::RESET;
    std::cout << "\n\n";
    
    rl_initialize();
    rl_catch_signals = 0;
    if (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO)) {
        rl_attempted_completion_function = repl_attempted_completion;
        rl_completion_append_character = ' ';
    }
    struct sigaction signal_action{};
    signal_action.sa_handler = signal_handler;
    sigemptyset(&signal_action.sa_mask);
    sigaction(SIGINT, &signal_action, nullptr);
    load_history();
    g_current_elf = &elf;
    
    while (true) {
        std::string input = get_input(color_prompt);

        if (readline_interrupted != 0) {
            readline_interrupted = 0;
            std::cout << "\n";
            continue;
        }
        
        if (input == "exit" || input == "quit" || input.empty()) {
            break;
        }
        
        if (!input.empty()) {
            add_to_history(input);
            if (g_cache_session) g_cache_session->record_command(input);
        }
        
        if (!execute_command(elf, input, use_color)) {
            break;
        }
    }

    save_history();
    g_current_elf = nullptr;
}

void print_version(bool use_color) {
    if (use_color) std::cout << Color::BOLD << Color::BLUE;
    std::cout << "bLEAK";
    if (use_color) std::cout << Color::RESET;
    std::cout << " " << BLEAK_VERSION << " (" << BLEAK_BUILD_INFO << ")\n"
              << "Copyright (C) 2026 kaizen_dragon\n"
              << "License: MIT\n"
              << "This is free software: you are free to change and redistribute it.\n"
              << "There is NO WARRANTY, to the extent permitted by law.\n"
              << "Project: ";
    if (use_color) std::cout << Color::BLUE;
    std::cout << "https://bleak-elf.vercel.app/";
    if (use_color) std::cout << Color::RESET;
    std::cout << "\n\n";
}

void print_usage(bool use_color) {
    std::cout << "Usage: bleak <binary> [command] [options]\n\n";
    print_help_body(use_color);
}

bool print_command_help(const std::string& command, bool use_color) {
    const size_t option_width = 16;
    auto heading = [use_color](const char* text) { print_help_heading(text, use_color); };
    auto option = [option_width](const char* name, const char* description) {
        std::cout << "  " << std::left << std::setw(option_width) << name << description << "\n";
    };

    if (command == "info") {
        std::cout << "Usage: bleak <binary> info\n"
                  << "Show ELF header information and protections.\n\n"
                  << "Example: bleak ./app info\n";
    } else if (command == "functions") {
        std::cout << "Usage: bleak <binary> functions [--all]\n"
                  << "List function symbols.\n\n";
        heading("Options:");
        option("--all", "Include all function symbols");
        std::cout << "\nExample: bleak ./app functions --all\n";
    } else if (command == "sections") {
        std::cout << "Usage: bleak <binary> sections\n"
                  << "List ELF sections.\n\n"
                  << "Example: bleak ./app sections\n";
    } else if (command == "segments") {
        std::cout << "Usage: bleak <binary> segments\n"
                  << "List program segments.\n\n"
                  << "Example: bleak ./app segments\n";
    } else if (command == "strings") {
        std::cout << "Usage: bleak <binary> strings [min_len]\n"
                  << "Print printable strings, using 4 as the default minimum length.\n\n"
                  << "Example: bleak ./app strings 8\n";
    } else if (command == "disas") {
        std::cout << "Usage: bleak <binary> disas <function|address>\n"
                  << "Disassemble a function or address.\n\n"
                  << "Example: bleak ./app disas main\n";
    } else if (command == "decompile") {
        std::cout << "Usage: bleak <binary> decompile <function|address>\n"
                  << "Decompile a function or address.\n\n"
                  << "Example: bleak ./app decompile main\n";
    } else if (command == "xrefs") {
        std::cout << "Usage: bleak <binary> xrefs <address>\n"
                  << "Find cross-references to an address.\n\n"
                  << "Example: bleak ./app xrefs 0x401000\n";
    } else if (command == "hexdump") {
        std::cout << "Usage: bleak <binary> hexdump <section> [offset] [len]\n"
                  << "Hex dump a section, optionally starting at an offset and limiting its length.\n\n"
                  << "Example: bleak ./app hexdump .text 0 128\n";
    } else if (command == "patch") {
        std::cout << "Usage: bleak <binary> patch <address> <hex_bytes>\n"
                  << "Patch bytes at an address.\n\n"
                  << "Example: bleak ./app patch 0x401000 9090\n";
    } else if (command == "rop") {
        std::cout << "Usage: bleak <binary> rop find [--pop|--syscall|--mov|--chain]\n"
                  << "       bleak <binary> rop export <addr1,addr2,...> <filename>\n"
                  << "Find ROP gadgets or export a ROP chain.\n\n";
        heading("Options:");
        option("find --pop", "Find pop/ret gadgets");
        option("find --syscall", "Find syscall gadgets");
        option("find --mov", "Find mov/ret gadgets");
        option("find --chain", "Build a ROP chain");
        std::cout << "\nExample: bleak ./app rop find --pop\n";
    } else if (command == "history") {
        std::cout << "Usage: bleak <binary> history\n"
                  << "Show command history.\n\n"
                  << "Example: bleak ./app history\n";
    } else if (command == "version") {
        std::cout << "Usage: bleak <binary> version\n"
                  << "Show version and build information.\n\n"
                  << "Example: bleak ./app version\n";
    } else {
        return false;
    }
    std::cout << std::right;
    return true;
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
                report_error("usage: rop export <addr1,addr2,...> <filename>");
                return false;
            }
            addrs.push_back(address);
        }
    }
    
    if (addrs.empty()) {
        report_error("no valid addresses provided");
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
        report_error("could not write to ", filename);
    }
    return true;
}
int main(int argc, char* argv[]) {
    const bool stdout_is_terminal = isatty(STDOUT_FILENO);
    const bool use_color = stdout_is_terminal && std::getenv("NO_COLOR") == nullptr;
    const bool color_prompt = use_color && isatty(STDIN_FILENO);
    g_error_use_color = isatty(STDERR_FILENO) && std::getenv("NO_COLOR") == nullptr;

    const auto is_help_flag = [](const char* arg) {
        return std::string(arg) == "--help" || std::string(arg) == "-h";
    };
    const auto is_command_name = [](const std::string& command) {
        return command == "info" || command == "functions" || command == "sections" ||
               command == "segments" || command == "strings" || command == "disas" ||
               command == "decompile" || command == "xrefs" || command == "hexdump" ||
               command == "patch" || command == "rop" || command == "history" ||
               command == "version";
    };

    if (argc >= 2 && is_help_flag(argv[1])) {
        print_usage(use_color);
        return 0;
    }

    // Command help is handled before loading a binary, so it is standalone and
    // never emits the startup header or records a cache entry.
    if (argc >= 2 && is_command_name(argv[1])) {
        if (argc >= 3 && is_help_flag(argv[2])) {
            print_command_help(argv[1], use_color);
            return 0;
        }
        if (argc == 2) {
            report_error("command '", argv[1], "' requires a binary");
            std::cerr << "run 'bleak <command> --help' for help\n";
            return 1;
        }
    }

    if (argc >= 3) {
        const std::string command = argv[2];
        bool command_help = false;
        for (int i = 3; i < argc; ++i) command_help = command_help || is_help_flag(argv[i]);
        if (command_help) {
            if (print_command_help(command, use_color)) return 0;
            report_error("unknown command '", command, "'");
            std::cerr << "run 'bleak --help' for a list of commands\n";
            return 1;
        }
    }

    if (argc == 3 && is_help_flag(argv[2])) {
        report_error("unknown command '", argv[1], "'");
        std::cerr << "run 'bleak --help' for a list of commands\n";
        return 1;
    }

    // Handle --version / -v first so it works with no binary argument at all.
    // This is the fastest way to confirm which bleak binary/build is actually
    // running, e.g. when PATH has multiple installs shadowing each other.
    if (argc >= 2 && (std::string(argv[1]) == "--version" || std::string(argv[1]) == "-v")) {
        print_version(use_color);
        return 0;
    }

    if (argc < 2) {
        print_usage(use_color);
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
        interactive_mode(elf, binary, use_color, color_prompt);
        return 0;
    }
    
    // Command mode (original functionality)
    std::string command = argv[2];
    std::string command_text = command;
    for (int i = 3; i < argc; ++i) command_text += " " + std::string(argv[i]);
    cache.record_command(command_text);
    if (stdout_is_terminal && command != "version") print_version(use_color);
    std::unique_ptr<Color::CommandGuard> command_guard;
    if (command != "decompile" && command != "info" && command != "help") command_guard = std::make_unique<Color::CommandGuard>(command, use_color);
    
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
                report_error("usage: strings [min_len]");
                return 1;
            }
            min_len = static_cast<size_t>(parsed_length);
        }
        cmd_strings(elf, min_len);
    }
    else if (command == "disas") {
        if (argc < 4) {
            report_error("missing function name or address");
            return 1;
        }
        Disassembler dis;
        cmd_disas(elf, dis, argv[3]);
    }
    else if (command == "decompile") {
        if (argc < 4) {
            report_error("missing function name or address");
            return 1;
        }
        return cmd_decompile(elf, argv[3]);
    }
    else if (command == "rop") {
        if (argc < 4) {
            report_error("missing ROP subcommand");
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
                report_error("missing gadget addresses or output filename");
                return 1;
            }
            if (!cmd_rop_export(elf, dis, argv[4], argv[5])) return 1;
        }
        else {
            report_error("unknown ROP subcommand '", subcommand, "'");
            return 1;
        }
    }
    else if (command == "xrefs") {
        if (argc < 4) {
            report_error("missing target address");
            return 1;
        }
        Disassembler dis;
        cmd_xrefs(elf, dis, argv[3]);
    }
    else if (command == "patch") {
        if (argc < 5) {
            report_error("missing address or hex bytes");
            return 1;
        }
        cmd_patch(elf, argv[3], argv[4]);
    }
    else if (command == "help") {
        print_usage(use_color);
    }
    else if (command == "version") {
        print_version(use_color);
    }
    else {
        report_error("unknown command '", command, "'");
        print_usage(use_color);
        return 1;
    }
    
    return 0;
}
