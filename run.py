"""Punto de entrada del servidor. Aplica SSL si esta configurado."""
import sys

import uvicorn

from app.config import settings


def _print_banner():
    print()
    print("=" * 70)
    print("  SECURITY CENTER - Launcher")
    print("=" * 70)
    print(f"  settings.json:    {settings.SETTINGS_FILE}  "
          f"({'OK' if settings.SETTINGS_FILE.exists() else 'NO'})")
    print(f"  .env:             {settings.ENV_FILE}  "
          f"({'OK' if settings.ENV_FILE.exists() else 'no'})")
    print(f"  Host:Port:        {settings.HOST}:{settings.PORT}")
    print(f"  HTTPS:            {settings.HTTPS}")
    print(f"  Workers:          {settings.WORKERS}")
    print(f"  Proxy headers:    {settings.PROXY_HEADERS}")
    print(f"  Debug:            {settings.DEBUG}")
    print("=" * 70)
    print()


def _validate_ssl() -> dict:
    if not settings.HTTPS:
        print("[INFO] HTTPS deshabilitado. Sirviendo en HTTP plano.")
        return {}

    cert_path = settings.BASE_DIR / settings.SSL_CERT
    key_path = settings.BASE_DIR / settings.SSL_KEY

    if not cert_path.exists():
        print(f"[ERROR] SSL_CERT no encontrado: {cert_path}")
        sys.exit(1)
    if not key_path.exists():
        print(f"[ERROR] SSL_KEY no encontrado: {key_path}")
        sys.exit(1)

    print(f"[OK] HTTPS habilitado")
    print(f"     Cert: {cert_path}")
    print(f"     Key:  {key_path}")
    return {
        "ssl_certfile": str(cert_path),
        "ssl_keyfile": str(key_path),
    }


def _warn_insecure_config():
    warnings_list = []

    if settings.PROXY_HEADERS:
        warnings_list.append(
            "PROXY_HEADERS=true: se confiaran los headers X-Forwarded-For. "
            "Solo activar detras de un proxy de confianza."
        )

    if not settings.HTTPS:
        warnings_list.append(
            "HTTPS deshabilitado: las credenciales viajan en claro."
        )

    if settings.JWT_SECRET_IS_RANDOM:
        warnings_list.append(
            "JWT_SECRET no definido en .env: se genero uno aleatorio. "
            "Los tokens se invalidaran al reiniciar."
        )

    if settings.DEBUG:
        warnings_list.append(
            "DEBUG=true: /docs estara accesible y hay logging verbose. "
            "Desactiva en produccion."
        )

    if warnings_list:
        print()
        for w in warnings_list:
            print(f"[WARN] {w}")
        print()


def main():
    _print_banner()
    _warn_insecure_config()
    ssl_kwargs = _validate_ssl()

    print()
    print("[INFO] Arrancando uvicorn...")
    print(f"[INFO] proxy_headers={settings.PROXY_HEADERS}")
    print()

    try:
        uvicorn.run(
            "app.main:app",
            host=settings.HOST,
            port=settings.PORT,
            workers=settings.WORKERS,
            reload=settings.DEBUG,
            log_level="debug" if settings.DEBUG else "info",
            proxy_headers=settings.PROXY_HEADERS,
            server_header=False,
            **ssl_kwargs,
        )
    except KeyboardInterrupt:
        print("\n[INFO] Interrupcion manual (Ctrl+C)")
    except Exception as e:
        print(f"\n[ERROR] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()