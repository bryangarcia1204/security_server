cmake_minimum_required(VERSION 3.18)
project(security_native CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── pybind11 ──────────────────────────────────────────────────────
find_package(pybind11 CONFIG REQUIRED)

# ── libtins ───────────────────────────────────────────────────────
# Buscar libtins instalado (por vcpkg, MSYS2, o manual)
# Ajusta LIBTINS_ROOT si lo instalaste en una ruta personalizada.
set(LIBTINS_ROOT "" CACHE PATH "Ruta a libtins (opcional)")

if(LIBTINS_ROOT)
    set(CMAKE_PREFIX_PATH "${LIBTINS_ROOT};${CMAKE_PREFIX_PATH}")
endif()

find_package(libtins CONFIG REQUIRED)

# ── Fuentes ───────────────────────────────────────────────────────
set(SOURCES
    threat_analyzer.cpp
    packet_monitor.cpp
    bindings.cpp
)

pybind11_add_module(security_native ${SOURCES})

# ── Includes ──────────────────────────────────────────────────────
target_include_directories(security_native PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    "C:/Npcap-sdk/Include"
)

# ── Enlazar libtins ───────────────────────────────────────────────
# El target de libtins en vcpkg se llama "tins" (no "libtins")
target_link_libraries(security_native PRIVATE tins)

# ── Definiciones para Windows ─────────────────────────────────────
if(WIN32)
    target_compile_definitions(security_native PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0600
    )
    target_include_directories(security_native PRIVATE
        "C:/Npcap-sdk/Include"
    )
    target_link_libraries(security_native PRIVATE
        ws2_32
        iphlpapi
        "C:/Npcap-sdk/Lib/x64/wpcap.lib"   # <-- ruta completa
    )
endif()

# ── Optimizaciones ────────────────────────────────────────────────
target_compile_options(security_native PRIVATE
    $<$<CONFIG:Release>:-O3>
)