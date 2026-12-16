@echo off
REM Genera certificado autofirmado para HTTPS
echo Generando certificado autofirmado...

where openssl >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [!] OpenSSL no encontrado en PATH.
    echo     Puedes usar el OpenSSL de MSYS2: C:\msys64\usr\bin\openssl.exe
    echo     O instalarlo desde https://slproweb.com/products/Win32OpenSSL.html
    exit /b 1
)

openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem ^
    -days 365 -nodes -subj "/CN=localhost" ^
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

echo.
echo [OK] Certificado generado: cert.pem y key.pem
echo      Añade a .env: SEC_HTTPS=true
pause