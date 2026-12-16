#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include "threat_analyzer.h"
#include "packet_monitor.h"

#include <string>
#include <vector>

namespace py = pybind11;
using namespace security;

// ── Helper: convertir std::string a py::bytes de forma segura ─────
static py::bytes to_py_bytes(const std::string& s) {
    return py::bytes(s.data(), s.size());
}

PYBIND11_MODULE(security_native, m) {
    m.doc() = "Modulo nativo de ciberseguridad (libtins + pybind11)";

    // ── InterfaceInfo ─────────────────────────────────────────────
    py::class_<InterfaceInfo>(m, "InterfaceInfo")
        .def_readonly("name",          &InterfaceInfo::name)
        .def_readonly("friendly_name", &InterfaceInfo::friendly_name)
        .def_readonly("ip_address",    &InterfaceInfo::ip_address)
        .def_readonly("hw_address",    &InterfaceInfo::hw_address)
        .def_readonly("is_up",         &InterfaceInfo::is_up)
        .def("__repr__", [](const InterfaceInfo& i) {
            return "<InterfaceInfo name=" + i.name +
                   " friendly=" + i.friendly_name +
                   " ip=" + i.ip_address +
                   " up=" + (i.is_up ? "true" : "false") + ">";
        });

    // ── ThreatMatch ───────────────────────────────────────────────
    py::class_<ThreatMatch>(m, "ThreatMatch")
        .def_readonly("threat_type",     &ThreatMatch::threat_type)
        .def_readonly("matched_pattern", &ThreatMatch::matched_pattern)
        .def_readonly("source_ip",       &ThreatMatch::source_ip)
        .def_readonly("severity",        &ThreatMatch::severity)
        .def_readonly("timestamp",       &ThreatMatch::timestamp)
        .def("__repr__", [](const ThreatMatch& t) {
            return "<ThreatMatch type=" + t.threat_type +
                   " severity=" + std::to_string(t.severity) +
                   " ip=" + t.source_ip + ">";
        });

    // ── ThreatAnalyzer ────────────────────────────────────────────
    // Los metodos analyze_payload y check_rate_limit son CPU-bound
    // (regex) y thread-safe. Liberamos el GIL para que uvicorn y
    // los threads de background puedan seguir corriendo.
    py::class_<ThreatAnalyzer>(m, "ThreatAnalyzer")
        .def(py::init<>())
        .def("analyze_payload", &ThreatAnalyzer::analyze_payload,
             py::arg("payload"), py::arg("source_ip"),
             py::call_guard<py::gil_scoped_release>(),
             "Analiza un payload y retorna las amenazas detectadas "
             "(libera el GIL)")
        .def("check_rate_limit", &ThreatAnalyzer::check_rate_limit,
             py::arg("ip"), py::arg("max_requests"), py::arg("window_seconds"),
             py::call_guard<py::gil_scoped_release>(),
             "Verifica si una IP excede el limite de peticiones "
             "(libera el GIL)")
        .def("get_threat_counters", &ThreatAnalyzer::get_threat_counters,
             "Retorna contadores de amenazas por tipo")
        .def("get_uptime_seconds",  &ThreatAnalyzer::get_uptime_seconds,
             "Tiempo de actividad del analizador")
        .def("reset_counters",      &ThreatAnalyzer::reset_counters,
             "Resetea los contadores de amenazas");

    // ── TrafficStats ──────────────────────────────────────────────
    py::class_<PacketMonitor::TrafficStats>(m, "TrafficStats")
        .def_readonly("bytes_in",  &PacketMonitor::TrafficStats::bytes_in)
        .def_readonly("bytes_out", &PacketMonitor::TrafficStats::bytes_out)
        .def_readonly("packets",   &PacketMonitor::TrafficStats::packets);

    // ── PacketMonitor ─────────────────────────────────────────────
    // start() abre el sniffer (I/O bloqueante) y stop() joinea el
    // thread (hasta 250ms). Ambos liberan el GIL.
    py::class_<PacketMonitor>(m, "PacketMonitor")
        .def(py::init<>())

        .def("start", &PacketMonitor::start,
             py::arg("interface_name") = "eth0",
             py::call_guard<py::gil_scoped_release>(),
             "Inicia la captura en la interfaz indicada "
             "(acepta GUID o nombre amigable como 'Wi-Fi') "
             "(libera el GIL)")

        .def("stop", &PacketMonitor::stop,
             py::call_guard<py::gil_scoped_release>(),
             "Detiene la captura. Llama a Sniffer::stop() antes del "
             "join() para desbloquear sniff_loop() inmediatamente. "
             "(libera el GIL)")

        .def("is_running", &PacketMonitor::is_running,
             "Indica si el monitor esta activo")

        .def("get_analyzer", &PacketMonitor::get_analyzer,
             py::return_value_policy::reference_internal,
             "Retorna el analizador de amenazas asociado")

        .def("get_packet_count", &PacketMonitor::get_packet_count,
             "Numero total de paquetes capturados")

        .def("get_last_error", [](const PacketMonitor& self) {
            return to_py_bytes(self.get_last_error());
        }, "Ultimo error de captura (retorna bytes)")

        .def("get_traffic_stats", &PacketMonitor::get_traffic_stats,
             "Estadisticas de trafico por IP")

        // ── Funciones estaticas ───────────────────────────────────
        // list_interfaces() itera sobre NetworkInterface::all() que
        // puede tardar; liberamos el GIL.
        .def_static("list_interfaces", &PacketMonitor::list_interfaces,
             py::call_guard<py::gil_scoped_release>(),
             "Lista todas las interfaces de red disponibles "
             "(libera el GIL)")

        .def_static("find_interface_by_friendly_name",
             &PacketMonitor::find_interface_by_friendly_name,
             py::arg("friendly_name"),
             py::call_guard<py::gil_scoped_release>(),
             "Busca una interfaz por su nombre amigable y retorna su "
             "GUID (libera el GIL)");

    // ── Utilidades ────────────────────────────────────────────────
    m.def("version", []() { return "2.0.0-libtins"; },
          "Version del modulo nativo");

    m.def("to_bytes", &to_py_bytes,
          py::arg("s"),
          "Convierte un string a bytes sin pasar por UTF-8");
}