@echo off
REM build_native.bat — Compila el módulo nativo con MinGW-w64 + libtins
setlocal

set PYTHON_EXE=python
set BUILD_DIR=native\build

echo === Compilando modulo nativo (MinGW-w64 + libtins) ===

REM Verificar MinGW
where g++ >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: MinGW-w64 (g++) no encontrado en PATH.
    echo Instala MSYS2 y agrega mingw64\bin al PATH.
    exit /b 1
)

REM Verificar pybind11
%PYTHON_EXE% -c "import pybind11" >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo Instalando pybind11...
    %PYTHON_EXE% -m pip install pybind11
)

REM Verificar libtins (vcpkg o ruta manual)
if not defined LIBTINS_ROOT (
    echo NOTA: Si libtins no esta en una ruta estandar, define LIBTINS_ROOT.
    echo Ejemplo: set LIBTINS_ROOT=C:\vcpkg\installed\x64-mingw-dynamic
)

if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
cd "%BUILD_DIR%"

REM Configurar con MinGW Makefiles
cmake ..\native -G "MinGW Makefiles" ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DPython_EXECUTABLE=%PYTHON_EXE% ^
    -DLIBTINS_ROOT="%LIBTINS_ROOT%"

if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Fallo la configuracion de CMake.
    exit /b 1
)

cmake --build . --config Release -j %NUMBER_OF_PROCESSORS%

if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Fallo la compilacion.
    exit /b 1
)

echo.
echo === Compilacion exitosa ===
echo Modulo: %BUILD_DIR%\security_native*.pyd
echo.
echo NOTA: Si falla al importar, copia estas DLLs de MinGW al
echo       mismo directorio que el .pyd:
echo       libstdc++-6.dll, libgcc_s_seh-1.dll, libwinpthread-1.dll
echo.

endlocal