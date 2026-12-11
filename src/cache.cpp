#include "cache.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <ctime>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

namespace {

class Sha256 {
public:
    Sha256() : m_bit_count(0), m_buffer_size(0) {
        m_state = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                   0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    }

    void update(const uint8_t* data, size_t size) {
        m_bit_count += static_cast<uint64_t>(size) * 8;
        while (size > 0) {
            size_t take = std::min(size, m_buffer.size() - m_buffer_size);
            std::copy(data, data + take, m_buffer.begin() + m_buffer_size);
            m_buffer_size += take;
            data += take;
            size -= take;
            if (m_buffer_size == m_buffer.size()) {
                transform(m_buffer.data());
                m_buffer_size = 0;
            }
        }
    }

    std::string finish() {
        m_buffer[m_buffer_size++] = 0x80;
        if (m_buffer_size > 56) {
            while (m_buffer_size < 64) m_buffer[m_buffer_size++] = 0;
            transform(m_buffer.data());
            m_buffer_size = 0;
        }
        while (m_buffer_size < 56) m_buffer[m_buffer_size++] = 0;
        for (int i = 7; i >= 0; --i) {
            m_buffer[m_buffer_size++] = static_cast<uint8_t>(m_bit_count >> (i * 8));
        }
        transform(m_buffer.data());

        std::ostringstream result;
        result << std::hex << std::setfill('0');
        for (uint32_t word : m_state) result << std::setw(8) << word;
        return result.str();
    }

private:
    static uint32_t rotr(uint32_t value, unsigned amount) {
        return (value >> amount) | (value << (32 - amount));
    }

    void transform(const uint8_t* block) {
        static constexpr uint32_t k[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
            0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
            0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
            0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
            0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
            0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
            0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
            0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
            0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) | block[i * 4 + 3];
        }
        for (size_t i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = m_state[0], b = m_state[1], c = m_state[2], d = m_state[3];
        uint32_t e = m_state[4], f = m_state[5], g = m_state[6], h = m_state[7];
        for (size_t i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t choice = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + s1 + choice + k[i] + w[i];
            uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + majority;
            h = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
        }
        m_state[0] += a; m_state[1] += b; m_state[2] += c; m_state[3] += d;
        m_state[4] += e; m_state[5] += f; m_state[6] += g; m_state[7] += h;
    }

    std::array<uint32_t, 8> m_state;
    std::array<uint8_t, 64> m_buffer{};
    uint64_t m_bit_count;
    size_t m_buffer_size;
};

std::string hash_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return {};
    Sha256 sha;
    std::array<uint8_t, 64 * 1024> buffer{};
    while (file) {
        file.read(reinterpret_cast<char*>(buffer.data()), buffer.size());
        std::streamsize count = file.gcount();
        if (count > 0) sha.update(buffer.data(), static_cast<size_t>(count));
    }
    if (!file.eof()) return {};
    return sha.finish();
}

std::string json_escape(const std::string& value) {
    std::ostringstream result;
    for (unsigned char c : value) {
        switch (c) {
        case '\\': result << "\\\\"; break;
        case '"': result << "\\\""; break;
        case '\n': result << "\\n"; break;
        case '\r': result << "\\r"; break;
        case '\t': result << "\\t"; break;
        default:
            if (c < 0x20) result << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
            else result << c;
        }
    }
    return result.str();
}

bool json_field(const std::string& json, const std::string& field, std::string& value) {
    std::string marker = "\"" + field + "\":\"";
    size_t start = json.find(marker);
    if (start == std::string::npos) return false;
    start += marker.size();
    std::string raw;
    bool escaped = false;
    for (size_t i = start; i < json.size(); ++i) {
        char c = json[i];
        if (escaped) {
            if (c == 'n') raw += '\n'; else if (c == 'r') raw += '\r'; else if (c == 't') raw += '\t';
            else if (c == '"' || c == '\\') raw += c; else return false;
            escaped = false;
        } else if (c == '\\') escaped = true;
        else if (c == '"') { value = raw; return true; }
        else raw += c;
    }
    return false;
}

std::string address_text(uint64_t address) {
    std::ostringstream result;
    result << "0x" << std::hex << address;
    return result.str();
}

} // namespace

CacheSession::CacheSession(const std::string& binary_path, const std::string& tool_version)
    : m_tool_version(tool_version), m_available(false), m_debug(std::getenv("BLEAK_DEBUG") != nullptr) {
    m_hash = hash_file(binary_path);
    if (m_hash.empty()) { report("cannot hash binary"); return; }
    m_session_dir = (std::filesystem::path(".bleak") / m_hash).string();
    std::error_code error;
    std::filesystem::create_directories(std::filesystem::path(m_session_dir) / "functions", error);
    if (error) { report("cannot create cache directory: " + error.message()); return; }
    m_available = true;
}

void CacheSession::report(const std::string& message) const {
    if (m_debug) std::cerr << "bleak cache: " << message << "\n";
}

std::string CacheSession::history_path() const {
    return (std::filesystem::path(m_session_dir) / ".bleak_history").string();
}

bool CacheSession::lookup(uint64_t address, const std::string& function, CacheEntry& entry) const {
    if (!m_available) return false;
    std::ifstream file(std::filesystem::path(m_session_dir) / "functions" / (address_text(address) + ".json"));
    if (!file) return false;
    std::string json((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    std::string tool_version;
    if (!json_field(json, "address", entry.address) || !json_field(json, "function", entry.function) ||
        !json_field(json, "tool_version", tool_version) || !json_field(json, "output", entry.output) ||
        entry.address != address_text(address) || entry.function != function || tool_version != m_tool_version) {
        report("ignored invalid or stale cache entry");
        return false;
    }
    return true;
}

void CacheSession::store(uint64_t address, const std::string& function, const std::string& output) const {
    if (!m_available) return;
    std::filesystem::path path = std::filesystem::path(m_session_dir) / "functions" / (address_text(address) + ".json");
    std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream file(temporary, std::ios::trunc);
    if (!file) { report("cannot write cache entry"); return; }
    file << "{\"address\":\"" << json_escape(address_text(address)) << "\",\"function\":\""
         << json_escape(function) << "\",\"tool_version\":\"" << json_escape(m_tool_version)
         << "\",\"output\":\"" << json_escape(output) << "\"}\n";
    file.close();
    if (!file) { report("cannot finish cache entry"); std::error_code ignored; std::filesystem::remove(temporary, ignored); return; }
    std::error_code error;
    std::filesystem::rename(temporary, path, error);
    if (error) { report("cannot replace cache entry: " + error.message()); std::filesystem::remove(temporary, error); }
}

bool CacheSession::lookup_decompile(uint64_t address, const std::string& decompiler_version,
                                    DecompileCacheEntry& entry) const {
    if (!m_available) return false;
    std::filesystem::path path = std::filesystem::path(m_session_dir) / "decompile" /
                                  (address_text(address) + ".json");
    std::ifstream file(path);
    if (!file) return false;
    std::string json((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (!json_field(json, "address", entry.address) || !json_field(json, "function", entry.function) ||
        !json_field(json, "tool_version", entry.tool_version) ||
        !json_field(json, "decompiler_version", entry.decompiler_version) ||
        !json_field(json, "output", entry.output) || entry.address != address_text(address) ||
        entry.tool_version != m_tool_version || entry.decompiler_version != decompiler_version) {
        report("ignored invalid or stale decompile cache entry");
        return false;
    }
    return true;
}

void CacheSession::store_decompile(uint64_t address, const std::string& function,
                                   const std::string& decompiler_version,
                                   const std::string& output) const {
    if (!m_available) return;
    std::filesystem::path directory = std::filesystem::path(m_session_dir) / "decompile";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) { report("cannot create decompile cache directory: " + error.message()); return; }

    std::filesystem::path path = directory / (address_text(address) + ".json");
    std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream file(temporary, std::ios::trunc);
    if (!file) { report("cannot write decompile cache entry"); return; }
    file << "{\"address\":\"" << json_escape(address_text(address)) << "\",\"function\":\""
         << json_escape(function) << "\",\"tool_version\":\"" << json_escape(m_tool_version)
         << "\",\"decompiler_version\":\"" << json_escape(decompiler_version)
         << "\",\"output\":\"" << json_escape(output) << "\"}\n";
    file.close();
    if (!file) {
        report("cannot finish decompile cache entry");
        std::filesystem::remove(temporary, error);
        return;
    }
    std::filesystem::rename(temporary, path, error);
    if (error) {
        report("cannot replace decompile cache entry: " + error.message());
        std::filesystem::remove(temporary, error);
    }
}

void CacheSession::record_command(const std::string& command) const {
    if (!m_available || command.empty()) return;
    std::ofstream file(std::filesystem::path(m_session_dir) / ".bleak_history", std::ios::app);
    if (!file) { report("cannot write cache history"); return; }
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_r(&timestamp, &utc);
    file << "#" << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ") << "\n" << command << "\n";
    if (!file) report("cannot finish cache history");
}
