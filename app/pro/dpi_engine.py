"""
DPI Engine: inspecciona payloads para extraer metadata de aplicacion.

Soporta:
  - HTTP/1.1: Host, Method, URI
  - DNS: query name, query type
  - TLS ClientHello: SNI (server name)
  - SSH: version banner
  - SMTP/IMAP/POP3: comandos basicos

NO descifra TLS. Solo lee metadata visible (SNI, certificados).
"""
import logging
import re
import struct
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class DPIMatch:
    """Resultado de un analisis DPI."""
    def __init__(self, application: str, **metadata):
        self.application = application
        self.metadata = metadata

    def __repr__(self):
        return f"<DPIMatch {self.application} {self.metadata}>"


class DPIEngine:
    """Motor de DPI. Detecta protocolo y extrae metadata."""

    # Firma minima TLS ClientHello
    TLS_HANDSHAKE = 0x16
    TLS_CLIENT_HELLO = 0x01

    def __init__(self):
        # Regex HTTP request line
        self._http_request_re = re.compile(
            rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+(\S+)\s+HTTP/",
            re.MULTILINE,
        )
        # Host header
        self._http_host_re = re.compile(
            rb"Host:\s*([^\r\n]+)", re.IGNORECASE
        )
        # User-Agent
        self._http_ua_re = re.compile(
            rb"User-Agent:\s*([^\r\n]+)", re.IGNORECASE
        )
        # Content-Type
        self._http_ct_re = re.compile(
            rb"Content-Type:\s*([^\r\n]+)", re.IGNORECASE
        )
        # SSH banner
        self._ssh_banner_re = re.compile(rb"^SSH-([\d.]+)-(\S+)")

    # ── Punto de entrada ──────────────────────────────────────────
    def inspect(
        self,
        payload: bytes,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: str = "TCP",
    ) -> Optional[DPIMatch]:
        """
        Inspecciona un payload. Retorna DPIMatch si detecta algo,
        o None.
        """
        if not payload or len(payload) < 4:
            return None

        try:
            # DNS por puerto 53 UDP/TCP
            if dst_port == 53 or src_port == 53:
                return self._inspect_dns(payload)

            # HTTP por puerto 80
            if dst_port == 80 or src_port == 80:
                return self._inspect_http(payload)

            # HTTPS por puerto 443
            if dst_port == 443 or src_port == 443:
                return self._inspect_tls(payload)

            # SSH por puerto 22
            if dst_port == 22 or src_port == 22:
                return self._inspect_ssh(payload)

            # SMTP por puerto 25/587
            if dst_port in (25, 587) or src_port in (25, 587):
                return self._inspect_smtp(payload)

            # Fallback: intentar detectar por contenido
            if payload.startswith(b"GET ") or payload.startswith(b"POST "):
                return self._inspect_http(payload)

        except Exception as e:
            logger.debug(f"DPI error: {e}")

        return None

    # ── HTTP ──────────────────────────────────────────────────────
    def _inspect_http(self, payload: bytes) -> Optional[DPIMatch]:
        match = self._http_request_re.match(payload[:512])
        if not match:
            return None

        method = match.group(1).decode("ascii", errors="ignore")
        uri = match.group(2).decode("utf-8", errors="ignore")

        host = ""
        host_match = self._http_host_re.search(payload[:2048])
        if host_match:
            host = host_match.group(1).decode("utf-8", errors="ignore").strip()

        ua = ""
        ua_match = self._http_ua_re.search(payload[:2048])
        if ua_match:
            ua = ua_match.group(1).decode("utf-8", errors="ignore").strip()[:200]

        ct = ""
        ct_match = self._http_ct_re.search(payload[:2048])
        if ct_match:
            ct = ct_match.group(1).decode("utf-8", errors="ignore").strip()

        return DPIMatch(
            "HTTP",
            method=method,
            uri=uri[:500],
            host=host[:253],
            user_agent=ua,
            content_type=ct,
        )

    # ── TLS ClientHello (SNI) ─────────────────────────────────────
    def _inspect_tls(self, payload: bytes) -> Optional[DPIMatch]:
        """
        Parsea el ClientHello de TLS para extraer el SNI.
        Solo inspecciona los primeros 512 bytes.
        """
        if len(payload) < 5:
            return None

        # Record layer: ContentType(1) Version(2) Length(2)
        if payload[0] != self.TLS_HANDSHAKE:
            return None

        record_length = struct.unpack("!H", payload[3:5])[0]
        if len(payload) < 5 + record_length:
            return None

        # Handshake: HandshakeType(1) Length(3)
        if payload[5] != self.TLS_CLIENT_HELLO:
            return None

        # Parsear extensiones para encontrar SNI (0x0000)
        try:
            sni = self._extract_tls_sni(payload[5:])
        except Exception as e:
            logger.debug(f"TLS SNI parse error: {e}")
            sni = None

        # Extraer tambien version TLS
        tls_version = ""
        if len(payload) > 9:
            ver = struct.unpack("!H", payload[9:11])[0]
            tls_version = {
                0x0301: "TLS 1.0",
                0x0302: "TLS 1.1",
                0x0303: "TLS 1.2",
                0x0304: "TLS 1.3",
            }.get(ver, f"0x{ver:04x}")

        return DPIMatch(
            "HTTPS",
            sni=sni or "",
            tls_version=tls_version,
        )

    def _extract_tls_sni(self, handshake: bytes) -> Optional[str]:
        """Extrae el SNI del ClientHello."""
        # handshake[0] = type, handshake[1:4] = length
        if len(handshake) < 4:
            return None

        pos = 4  # skip handshake header

        # ClientHello: version(2) random(32)
        if len(handshake) < pos + 34:
            return None
        pos += 34

        # Session ID
        if pos >= len(handshake):
            return None
        session_id_len = handshake[pos]
        pos += 1 + session_id_len

        # Cipher suites
        if pos + 2 > len(handshake):
            return None
        cipher_len = struct.unpack("!H", handshake[pos:pos+2])[0]
        pos += 2 + cipher_len

        # Compression methods
        if pos >= len(handshake):
            return None
        comp_len = handshake[pos]
        pos += 1 + comp_len

        # Extensions
        if pos + 2 > len(handshake):
            return None
        ext_len = struct.unpack("!H", handshake[pos:pos+2])[0]
        pos += 2

        end = min(pos + ext_len, len(handshake))

        while pos + 4 <= end:
            ext_type = struct.unpack("!H", handshake[pos:pos+2])[0]
            ext_data_len = struct.unpack("!H", handshake[pos+2:pos+4])[0]
            pos += 4

            if ext_type == 0x0000:  # SNI
                if pos + 5 > end:
                    return None
                # Server Name List Length(2) Type(1) NameLength(2) Name
                sni_len = struct.unpack("!H", handshake[pos+3:pos+5])[0]
                sni = handshake[pos+5:pos+5+sni_len]
                return sni.decode("ascii", errors="ignore")

            pos += ext_data_len

        return None

    # ── DNS ───────────────────────────────────────────────────────
    def _inspect_dns(self, payload: bytes) -> Optional[DPIMatch]:
        """
        Parsea el header DNS y extrae la query (nombre + tipo).
        """
        if len(payload) < 12:
            return None

        # Header: ID(2) Flags(2) QDCount(2) ANCount(2) NSCount(2) ARCount(2)
        try:
            _id, flags, qdcount = struct.unpack("!HHH", payload[:6])
        except struct.error:
            return None

        if qdcount == 0:
            return None

        # Parsear el primer nombre
        pos = 12
        labels = []
        while pos < len(payload) and pos < 512:
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if length > 63:
                break  # Compresion o error
            pos += 1
            if pos + length > len(payload):
                break
            labels.append(payload[pos:pos+length].decode("ascii", errors="ignore"))
            pos += length

        domain = ".".join(labels)

        # Query type
        qtype = ""
        if pos + 2 <= len(payload):
            qtype_num = struct.unpack("!H", payload[pos:pos+2])[0]
            qtype = {
                1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
                15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
                255: "ANY", 65: "HTTPS",
            }.get(qtype_num, f"TYPE{qtype_num}")

        is_query = not (flags & 0x8000)

        return DPIMatch(
            "DNS",
            domain=domain,
            qtype=qtype,
            is_query=is_query,
        )

    # ── SSH ───────────────────────────────────────────────────────
    def _inspect_ssh(self, payload: bytes) -> Optional[DPIMatch]:
        match = self._ssh_banner_re.match(payload[:64])
        if match:
            return DPIMatch(
                "SSH",
                version=match.group(1).decode("ascii", errors="ignore"),
                software=match.group(2).decode("ascii", errors="ignore"),
            )
        return None

    # ── SMTP ──────────────────────────────────────────────────────
    def _inspect_smtp(self, payload: bytes) -> Optional[DPIMatch]:
        try:
            text = payload[:512].decode("utf-8", errors="ignore")
        except Exception:
            return None

        # Buscar HELO/EHLO/MAIL FROM/RCPT TO
        m = re.search(r"\b(EHLO|HELO)\s+(\S+)", text, re.IGNORECASE)
        helo = m.group(2) if m else ""

        m = re.search(r"MAIL FROM:\s*<([^>]+)>", text, re.IGNORECASE)
        mail_from = m.group(1) if m else ""

        m = re.search(r"RCPT TO:\s*<([^>]+)>", text, re.IGNORECASE)
        rcpt_to = m.group(1) if m else ""

        if helo or mail_from or rcpt_to:
            return DPIMatch(
                "SMTP",
                helo=helo,
                mail_from=mail_from,
                rcpt_to=rcpt_to,
            )
        return None


dpi_engine = DPIEngine()