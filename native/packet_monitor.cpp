#include "packet_monitor.h"

#include <tins/tins.h>

#include <iostream>
#include <string>
#include <algorithm>
#include <cctype>
#include <sstream>
#include <chrono>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

namespace security {

using namespace Tins;

// ── Helper: saneo de mensajes a ASCII puro ────────────────────────
static std::string sanitize_ascii(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c >= 32 && c < 127) {
            out += static_cast<char>(c);
        } else if (c == '\n' || c == '\t' || c == '\r') {
            out += ' ';
        } else {
            out += '?';
        }
    }
    return out;
}

// ── Helper: convertir wstring a UTF-8 REAL ────────────────────────
static std::string wstring_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return {};

#ifdef _WIN32
    int size_needed = WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.data(), static_cast<int>(wstr.size()),
        nullptr, 0,
        nullptr, nullptr
    );
    if (size_needed <= 0) return {};

    std::string out(size_needed, 0);
    int written = WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.data(), static_cast<int>(wstr.size()),
        out.data(), size_needed,
        nullptr, nullptr
    );
    if (written <= 0) return {};
    return out;
#else
    std::string out;
    out.reserve(wstr.size());
    for (wchar_t wc : wstr) {
        if (wc < 128) {
            out += static_cast<char>(wc);
        } else {
            out += '?';
        }
    }
    return out;
#endif
}

// ── Helper: comparación case-insensitive (solo ASCII) ─────────────
static bool iequals_ascii(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 128 || cb >= 128) {
            if (ca != cb) return false;
            continue;
        }
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

// ── Helper: trim whitespace ────────────────────────────────────────
static std::string trim(const std::string& s) {
    size_t start = 0;
    size_t end = s.size();
    while (start < end && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) end--;
    return s.substr(start, end - start);
}

// ── Helper: normalizar espacios múltiples ─────────────────────────
static std::string normalize_spaces(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    bool prev_space = false;
    for (char c : s) {
        if (c == ' ' || c == '\t') {
            if (!prev_space) {
                out += ' ';
                prev_space = true;
            }
        } else {
            out += c;
            prev_space = false;
        }
    }
    return out;
}

// ══════════════════════════════════════════════════════════════════
// Listado de interfaces
// ══════════════════════════════════════════════════════════════════
std::vector<InterfaceInfo> PacketMonitor::list_interfaces() {
    std::vector<InterfaceInfo> result;

    try {
        for (const auto& iface : NetworkInterface::all()) {
            InterfaceInfo info;
            info.name = iface.name();

#ifdef _WIN32
            info.friendly_name = wstring_to_utf8(iface.friendly_name());
#else
            info.friendly_name = iface.name();
#endif

            auto iface_info = iface.info();
            info.ip_address = iface_info.ip_addr.to_string();
            info.hw_address = iface_info.hw_addr.to_string();
            info.is_up      = iface.is_up();

            result.push_back(std::move(info));
        }
    } catch (const std::exception& e) {
        // Retornar lo recopilado
    }

    return result;
}

// ══════════════════════════════════════════════════════════════════
// Buscar interfaz por friendly name (UTF-8 aware)
// ══════════════════════════════════════════════════════════════════
std::string PacketMonitor::find_interface_by_friendly_name(
    const std::string& friendly)
{
    if (friendly.empty()) return {};

    std::string target = trim(normalize_spaces(friendly));

    for (const auto& iface : NetworkInterface::all()) {
#ifdef _WIN32
        std::string fname = wstring_to_utf8(iface.friendly_name());
#else
        std::string fname = iface.name();
#endif
        std::string candidate = trim(normalize_spaces(fname));
        if (candidate == target) {
            return iface.name();
        }
    }

    for (const auto& iface : NetworkInterface::all()) {
#ifdef _WIN32
        std::string fname = wstring_to_utf8(iface.friendly_name());
#else
        std::string fname = iface.name();
#endif
        std::string candidate = trim(normalize_spaces(fname));
        if (iequals_ascii(candidate, target)) {
            return iface.name();
        }
    }

    for (const auto& iface : NetworkInterface::all()) {
#ifdef _WIN32
        std::string fname = wstring_to_utf8(iface.friendly_name());
#else
        std::string fname = iface.name();
#endif
        std::string candidate = trim(normalize_spaces(fname));
        if (!target.empty() && candidate.find(target) != std::string::npos) {
            return iface.name();
        }
    }

    for (const auto& iface : NetworkInterface::all()) {
        if (iface.name() == friendly) {
            return iface.name();
        }
    }

    return {};
}

// ══════════════════════════════════════════════════════════════════
// Ciclo de vida
// ══════════════════════════════════════════════════════════════════
PacketMonitor::PacketMonitor() : running_(false) {}

PacketMonitor::~PacketMonitor() {
    stop();
}

bool PacketMonitor::start(const std::string& iface) {
    if (running_.load()) return false;

    if (iface.empty()) {
        last_error_ = "Nombre de interfaz vacio";
        return false;
    }

    std::string real_iface = iface;

    bool looks_like_guid = (!iface.empty() && iface[0] == '{');
    bool looks_like_npf  = (iface.find("\\Device\\NPF_") != std::string::npos);

    if (!looks_like_guid && !looks_like_npf) {
        std::string guid = find_interface_by_friendly_name(iface);
        if (!guid.empty()) {
            real_iface = guid;
        } else {
            std::string list;
            for (const auto& i : list_interfaces()) {
                list += i.friendly_name + " | ";
            }
            last_error_ = sanitize_ascii(
                std::string("Interfaz no encontrada: '") + iface +
                "'. Disponibles: " + list);
            return false;
        }
    }

    try {
        SnifferConfiguration config;
        config.set_promisc_mode(true);
        config.set_filter("ip");
        config.set_snap_len(65535);
        // *** CRITICO: timeout corto para que sniff_loop() se despierte
        //     cada 250ms y chequee running_. Sin esto, stop() tarda
        //     hasta el siguiente paquete o timeout por defecto. ***
        config.set_timeout(250);

        sniffer_  = std::make_unique<Sniffer>(real_iface, config);
        analyzer_ = std::make_unique<ThreatAnalyzer>();
        running_.store(true);

        capture_thread_ = std::thread([this]() {
            this->capture_loop();
        });

        return true;
    } catch (const std::exception& e) {
        last_error_ = sanitize_ascii(
            std::string("Error abriendo interfaz '") + real_iface +
            "': " + e.what());
        running_.store(false);
        return false;
    } catch (...) {
        last_error_ = "Error desconocido al abrir la interfaz";
        running_.store(false);
        return false;
    }
}

void PacketMonitor::stop() {
    if (!running_.load()) {
        if (capture_thread_.joinable()) {
            try { capture_thread_.join(); } catch (...) {}
        }
        sniffer_.reset();
        analyzer_.reset();
        return;
    }

    // Marcar como no-running. Esto hace que:
    //   - El lambda del sniff_loop devuelva false en el proximo paquete
    //   - Si no hay trafico, el timeout de 250ms hara salir sniff_loop
    //
    // NOTA: libtins NO tiene Sniffer::stop(). Por eso configuramos
    // config.set_timeout(250) en start() como unico mecanismo para
    // interrumpir el sniff_loop bloqueante cuando no hay trafico.
    running_.store(false);

    // Esperar al thread de captura (sale en <300ms por el timeout)
    if (capture_thread_.joinable()) {
        try {
            capture_thread_.join();
        } catch (...) {
            // Ignorar
        }
    }

    // Liberar recursos
    sniffer_.reset();
    analyzer_.reset();
}

void PacketMonitor::capture_loop() {
    try {
        sniffer_->sniff_loop([this](Packet& packet) {
            if (!running_.load()) return false;
            this->process_packet(packet);
            return true;
        });
    } catch (const std::exception& e) {
        last_error_ = sanitize_ascii(
            std::string("Error en captura: ") + e.what());
        running_.store(false);
    } catch (...) {
        last_error_ = "Error desconocido en el bucle de captura";
        running_.store(false);
    }
}

void PacketMonitor::process_packet(Packet& packet) {
    packet_count_.fetch_add(1);

    if (!packet.pdu()->find_pdu<IP>()) return;

    const IP& ip = packet.pdu()->rfind_pdu<IP>();
    std::string src_ip = ip.src_addr().to_string();
    std::string dst_ip = ip.dst_addr().to_string();

    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        auto& src_stats = traffic_stats_[src_ip];
        src_stats.bytes_out += ip.size();
        src_stats.packets++;

        auto& dst_stats = traffic_stats_[dst_ip];
        dst_stats.bytes_in += ip.size();
        dst_stats.packets++;
    }

    if (const TCP* tcp = ip.find_pdu<TCP>()) {
        if (tcp->inner_pdu() && tcp->inner_pdu()->size() > 0) {
            try {
                const auto& raw = tcp->inner_pdu()->serialize();
                std::string payload(
                    reinterpret_cast<const char*>(raw.data()),
                    raw.size());
                if (analyzer_) {
                    analyzer_->analyze_payload(payload, src_ip);
                }
            } catch (...) {}
        }
    }

    if (const UDP* udp = ip.find_pdu<UDP>()) {
        if (udp->inner_pdu() && udp->inner_pdu()->size() > 0) {
            try {
                const auto& raw = udp->inner_pdu()->serialize();
                std::string payload(
                    reinterpret_cast<const char*>(raw.data()),
                    raw.size());
                if (analyzer_) {
                    analyzer_->analyze_payload(payload, src_ip);
                }
            } catch (...) {}
        }
    }
}

} // namespace security