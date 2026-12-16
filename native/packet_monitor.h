#pragma once

#include "threat_analyzer.h"

#include <tins/tins.h>

#include <memory>
#include <thread>
#include <atomic>
#include <unordered_map>
#include <mutex>
#include <string>
#include <vector>
#include <cstdint>
#include <condition_variable>

namespace security {

struct InterfaceInfo {
    std::string name;          // GUID
    std::string friendly_name; // "Wi-Fi", "Conexión de área local* 12", etc.
    std::string ip_address;
    std::string hw_address;
    bool is_up;
};

class PacketMonitor {
public:
    struct TrafficStats {
        uint64_t bytes_in  = 0;
        uint64_t bytes_out = 0;
        uint64_t packets   = 0;
    };

    PacketMonitor();
    ~PacketMonitor();

    PacketMonitor(const PacketMonitor&) = delete;
    PacketMonitor& operator=(const PacketMonitor&) = delete;

    bool start(const std::string& iface);
    void stop();

    bool is_running() const { return running_.load(); }
    ThreatAnalyzer* get_analyzer() { return analyzer_.get(); }
    std::string get_last_error() const { return last_error_; }
    uint64_t get_packet_count() const { return packet_count_.load(); }

    std::unordered_map<std::string, TrafficStats> get_traffic_stats() {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        return traffic_stats_;
    }

    static std::vector<InterfaceInfo> list_interfaces();
    static std::string find_interface_by_friendly_name(const std::string& friendly);

private:
    std::unique_ptr<Tins::Sniffer>  sniffer_;
    std::unique_ptr<ThreatAnalyzer> analyzer_;
    std::atomic<bool>               running_;
    std::atomic<uint64_t>           packet_count_{0};
    std::thread                     capture_thread_;
    std::string                     last_error_;

    std::unordered_map<std::string, TrafficStats> traffic_stats_;
    mutable std::mutex              stats_mutex_;

    void capture_loop();
    void process_packet(Tins::Packet& packet);
};

} // namespace security