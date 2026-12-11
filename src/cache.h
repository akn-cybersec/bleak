#ifndef BLEAK_CACHE_H
#define BLEAK_CACHE_H

#include <cstdint>
#include <string>

struct CacheEntry {
    std::string address;
    std::string function;
    std::string output;
};

struct DecompileCacheEntry {
    std::string address;
    std::string function;
    std::string tool_version;
    std::string decompiler_version;
    std::string output;
};

class CacheSession {
public:
    CacheSession(const std::string& binary_path, const std::string& tool_version);

    bool available() const { return m_available; }
    std::string history_path() const;
    bool lookup(uint64_t address, const std::string& function, CacheEntry& entry) const;
    void store(uint64_t address, const std::string& function, const std::string& output) const;
    bool lookup_decompile(uint64_t address, const std::string& decompiler_version,
                          DecompileCacheEntry& entry) const;
    void store_decompile(uint64_t address, const std::string& function,
                         const std::string& decompiler_version, const std::string& output) const;
    void record_command(const std::string& command) const;

private:
    void report(const std::string& message) const;

    std::string m_hash;
    std::string m_tool_version;
    std::string m_session_dir;
    bool m_available;
    bool m_debug;
};

#endif
