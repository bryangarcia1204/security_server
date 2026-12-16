#include "threat_analyzer.h"

#include <sstream>
#include <iomanip>
#include <algorithm>

namespace security {

ThreatAnalyzer::ThreatAnalyzer() {
    compile_patterns();
    start_time_ = std::chrono::steady_clock::now();
}

std::vector<ThreatMatch> ThreatAnalyzer::analyze_payload(
    const std::string& payload,
    const std::string& source_ip)
{
    std::vector<ThreatMatch> matches;
    if (payload.size() < 3) return matches;

    // Doble URL-decode para evadir ofuscación simple
    std::string decoded = url_decode(url_decode(payload));

    std::lock_guard<std::mutex> lock(mutex_);

    for (auto& [type, patterns] : patterns_) {
        for (auto& [pat_str, regex] : patterns) {
            if (std::regex_search(decoded, regex)) {
                ThreatMatch m;
                m.threat_type     = type;
                m.matched_pattern = pat_str;
                m.source_ip       = source_ip;
                m.severity        = severity_map_.at(type);
                m.timestamp       = current_timestamp();
                matches.push_back(m);
                threat_counters_[type]++;
            }
        }
    }
    return matches;
}

bool ThreatAnalyzer::check_rate_limit(
    const std::string& ip,
    int max_requests,
    int window_seconds)
{
    std::lock_guard<std::mutex> lock(rate_mutex_);
    auto now    = std::chrono::steady_clock::now();
    auto& entry = rate_table_[ip];
    auto cutoff = now - std::chrono::seconds(window_seconds);

    // Limpiar entradas antiguas
    auto it = entry.begin();
    while (it != entry.end() && *it < cutoff) {
        it = entry.erase(it);
    }

    if (entry.size() >= static_cast<size_t>(max_requests)) {
        return false; // Bloqueado
    }
    entry.push_back(now);
    return true;
}

std::unordered_map<std::string, int> ThreatAnalyzer::get_threat_counters() {
    std::lock_guard<std::mutex> lock(mutex_);
    return threat_counters_;
}

double ThreatAnalyzer::get_uptime_seconds() const {
    auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(now - start_time_).count();
}

void ThreatAnalyzer::reset_counters() {
    std::lock_guard<std::mutex> lock(mutex_);
    threat_counters_.clear();
}

// ── Patrones ───────────────────────────────────────────────────────
void ThreatAnalyzer::compile_patterns() {
    // ══════════════════════════════════════════════════════════════
    // SQL INJECTION (corregido: comilla de cierre opcional)
    // ══════════════════════════════════════════════════════════════
    // UNION SELECT / SELECT ... FROM
    add_pattern("sqli",
        R"((\b(union|select|insert|update|delete|drop|alter)\b\s+.*\b(from|into|table)\b))",
        4);

    // ' OR 'x'='y'  |  ' OR 'x'='y  (comilla final opcional)
    add_pattern("sqli",
        R"(['\"][\s]*(\bor\b|\band\b)[\s]+['\"][^'\"]*['\"][\s]*=[\s]*['\"][^'\"]*['\"]?)",
        4);

    // ' OR 'x'='y  (bloque con comilla de apertura pero sin cierre)
    add_pattern("sqli",
        R"(['\"][\s]*(\bor\b|\band\b)[\s]+['\"][^'\"]*['\"][\s]*=[\s]*['\"])",
        4);

    // ' OR 1=1   |   ' OR 1=1--   |   ' OR 1=1#
    add_pattern("sqli",
        R"(['\"][\s]*(\bor\b|\band\b)[\s]+\d+[\s]*=[\s]*\d+)",
        4);

    // 1 OR 1=1   |   1 AND 1=1
    add_pattern("sqli",
        R"(\b\d+[\s]+(\bor\b|\band\b)[\s]+\d+[\s]*=[\s]*\d+)",
        4);

    // Comentarios SQL al final
    add_pattern("sqli", R"(--[\s]*$)", 3);
    add_pattern("sqli", R"(\#[\s]*$)", 3);
    add_pattern("sqli", R"(/\*!\d*.*?\*/)", 3);

    // Timing attacks
    add_pattern("sqli", R"(\bwaitfor[\s]+delay\b)", 4);
    add_pattern("sqli", R"(\bbenchmark[\s]*\()", 4);
    add_pattern("sqli", R"(\bsleep[\s]*\([\s]*\d+[\s]*\))", 4);
    add_pattern("sqli", R"(\bpg_sleep[\s]*\()", 4);

    // ══════════════════════════════════════════════════════════════
    // XSS
    // ══════════════════════════════════════════════════════════════
    add_pattern("xss", R"(<\s*script[^>]*>)", 4);
    add_pattern("xss", R"(javascript\s*:)", 3);
    add_pattern("xss", R"(on(error|load|click|mouseover|focus|submit)\s*=)", 3);
    add_pattern("xss", R"(<\s*(iframe|object|embed|applet)[^>]*>)", 3);
    add_pattern("xss", R"(eval\s*\()", 3);

    // ══════════════════════════════════════════════════════════════
    // COMMAND INJECTION (Linux + Windows, ampliado)
    // ══════════════════════════════════════════════════════════════
    const std::string shell_cmds =
        "(cat|ls|id|whoami|curl|wget|nc|netcat|bash|sh|zsh|rm|cp|mv|"
        "kill|pkill|ps|env|export|chmod|chown|sudo|su|uname|hostname|"
        "ifconfig|ipconfig|netstat|ping|nslookup|dig|tracert|"
        "sed|awk|grep|find|xargs|tar|gzip|unzip|ln|mkdir|rmdir|touch|"
        "head|tail|less|more|vi|nano|ssh|scp|rsync|tee|sort|"
        "dir|type|del|copy|move|ren|md|rd|cls|ver|vol|"
        "powershell|pwsh|cmd|wmic|reg|regedit|"
        "net|sc|schtasks|tasklist|taskkill|"
        "bitsadmin|cscript|wscript|mshta|certutil|"
        "rundll32|regsvr32|msiexec|"
        "systeminfo|driverquery|gpresult|gpupdate|"
        "at|shutdown|format|diskpart|fdisk|bcdedit)";

    // ; cmd, & cmd, | cmd, ` cmd
    add_pattern("cmdi",
        std::string(R"([;&|`]\s*)") + shell_cmds + R"(\b)", 4);
    // $(cmd) y `` (contenido no vacio)
    add_pattern("cmdi", R"(\$\([^)]{2,}\))", 4);
    add_pattern("cmdi", R"(`[^`\s]{3,}`)", 4);
    // | cmd
    add_pattern("cmdi",
        std::string(R"(\|\s*)") + shell_cmds + R"(\b)", 4);

    // ══════════════════════════════════════════════════════════════
    // PATH TRAVERSAL (Linux + Windows)
    // ══════════════════════════════════════════════════════════════
    add_pattern("path_traversal", R"((\.\./){2,})", 3);
    add_pattern("path_traversal", R"((\.\.\\){2,})", 3);
    add_pattern("path_traversal", R"(%2e%2e(%2f|%5c))", 3);

    // ══════════════════════════════════════════════════════════════
    // SSRF
    // ══════════════════════════════════════════════════════════════
    add_pattern("ssrf", R"(https?://(127\.0\.0\.1|localhost|0\.0\.0\.0))", 4);
    add_pattern("ssrf", R"(https?://(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.))", 4);
    add_pattern("ssrf", R"(^(file|gopher|dict|ftp)://)", 4);
    add_pattern("ssrf", R"(https?://\[::1\])", 4);

    // ══════════════════════════════════════════════════════════════
    // XXE
    // ══════════════════════════════════════════════════════════════
    add_pattern("xxe", R"(<!ENTITY\b)", 4);
    add_pattern("xxe", R"(<!DOCTYPE\s+\w+\s+\[)", 4);
    add_pattern("xxe", R"(SYSTEM\s+['\"])", 4);

    // ══════════════════════════════════════════════════════════════
    // SSTI
    // ══════════════════════════════════════════════════════════════
    add_pattern("ssti", R"(\{\{.{2,}\}\})", 3);
    add_pattern("ssti", R"(\{%.{2,}%\})", 3);
    add_pattern("ssti", R"(\$\{.+\})", 3);

    // ══════════════════════════════════════════════════════════════
    // NOSQL
    // ══════════════════════════════════════════════════════════════
    add_pattern("nosql", R"(\$(where|ne|gt|regex|exists)\b)", 3);

    // ══════════════════════════════════════════════════════════════
    // PROMPT INJECTION
    // ══════════════════════════════════════════════════════════════
    add_pattern("prompt_injection",
        R"(ignore\s+(previous|above|all)\s+instructions)", 3);
    add_pattern("prompt_injection",
        R"(system\s*:\s*you\s+are)", 3);
}

void ThreatAnalyzer::add_pattern(
    const std::string& type,
    const std::string& pattern,
    int severity)
{
    try {
        patterns_[type].emplace_back(
            pattern,
            std::regex(pattern, std::regex::icase | std::regex::optimize));
        auto it = severity_map_.find(type);
        if (it == severity_map_.end() || it->second < severity) {
            severity_map_[type] = severity;
        }
    } catch (const std::regex_error&) {
        // Ignorar patrones inválidos
    }
}

std::string ThreatAnalyzer::url_decode(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            int hex;
            std::istringstream iss(input.substr(i + 1, 2));
            if (iss >> std::hex >> hex) {
                out += static_cast<char>(hex);
                i += 2;
                continue;
            }
        }
        out += (input[i] == '+') ? ' ' : input[i];
    }
    return out;
}

double ThreatAnalyzer::current_timestamp() {
    return std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace security