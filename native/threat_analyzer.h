#pragma once

#include <string>
#include <vector>
#include <regex>
#include <unordered_map>
#include <chrono>
#include <mutex>

namespace security {

struct ThreatMatch {
    std::string threat_type;
    std::string matched_pattern;
    std::string source_ip;
    int severity;
    double timestamp;
};

class ThreatAnalyzer {
public:
    ThreatAnalyzer();
    ~ThreatAnalyzer() = default;

    // Analiza un payload de texto y retorna amenazas detectadas.
    // Thread-safe: puede llamarse desde multiples threads concurrentemente.
    std::vector<ThreatMatch> analyze_payload(
        const std::string& payload,
        const std::string& source_ip);

    // Rate limiting por IP (ventana deslizante). Thread-safe.
    bool check_rate_limit(
        const std::string& ip,
        int max_requests,
        int window_seconds);

    // Estadisticas (thread-safe).
    std::unordered_map<std::string, int> get_threat_counters();
    double get_uptime_seconds() const;
    void reset_counters();

private:
    std::unordered_map<std::string,
        std::vector<std::pair<std::string, std::regex>>> patterns_;
    std::unordered_map<std::string, int> severity_map_;
    std::unordered_map<std::string, int> threat_counters_;

    std::unordered_map<std::string,
        std::vector<std::chrono::steady_clock::time_point>> rate_table_;

    std::mutex mutex_;
    std::mutex rate_mutex_;
    std::chrono::steady_clock::time_point start_time_;

    void compile_patterns();
    void add_pattern(const std::string& type,
                     const std::string& pattern,
                     int severity);
    static std::string url_decode(const std::string& input);
    static double current_timestamp();
};

} // namespace security