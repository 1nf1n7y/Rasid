import socket
from impacket.smbconnection import SMBConnection, SessionError

HTTP_PORTS = (80, 8080, 8180)
SMB_PORTS = (139, 445)
TELNET_PORT = 23
MYSQL_PORT = 3306
MAX_BANNER_BYTES = 8192

# Telnet protocol bytes
IAC = 255
DO, DONT, WILL, WONT = 253, 254, 251, 252
SB, SE = 250, 240


def _strip_telnet_iac(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != IAC:
            out.append(b)
            i += 1
            continue

        # IAC at end of buffer
        if i + 1 >= n:
            break

        cmd = data[i + 1]
        if cmd == IAC:
            # Escaped 0xFF literal
            out.append(IAC)
            i += 2
        elif cmd in (WILL, WONT, DO, DONT):
            # 3-byte negotiation sequence: IAC, cmd, option
            i += 3
        elif cmd == SB:
            # Subnegotiation until IAC SE
            end = i + 2
            while end + 1 < n:
                if data[end] == IAC and data[end + 1] == SE:
                    end += 2
                    break
                end += 1
            else:
                break
            i = end
        else:
            # Other 2-byte IAC commands
            i += 2

    return bytes(out)


def _clean_printable(text: str) -> str:
    return "".join(ch for ch in text if ch.isprintable() or ch in ("\r", "\n", "\t")).strip()


def _format_smb_dialect(dialect: object) -> str:
    return "Unknown" if dialect is None else str(dialect)


def grab_smb_banner(target: str, port: int = 445, timeout: float = 2.0) -> str | None:
    conn = None
    try:
        conn = SMBConnection("*SMBSERVER", target, sess_port=port, timeout=timeout)
        try:
            conn.login("", "")
        except SessionError:
            pass

        name_info = (conn.getServerName() or "").strip() or target
        os_info = (conn.getServerOS() or "").strip() or "Unknown OS"
        dialect_info = _format_smb_dialect(conn.getDialect())
        return f"{name_info} | {os_info} | Dialect: {dialect_info}"
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _read_socket_data(sock: socket.socket, stop_on_http_headers: bool = False) -> bytes:
    chunks: list[bytes] = []
    total_bytes = 0

    while total_bytes < MAX_BANNER_BYTES:
        try:
            chunk = sock.recv(min(1024, MAX_BANNER_BYTES - total_bytes))
            if not chunk:
                break
            chunks.append(chunk)
            total_bytes += len(chunk)

            if stop_on_http_headers and b"\r\n\r\n" in b"".join(chunks):
                break
        except socket.timeout:
            break

    return b"".join(chunks)


def _parse_mysql_banner(data: bytes) -> str:
    if len(data) > 6 and data[4] == 10:
        version = data[5:].split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
        if version:
            return f"MySQL {version}"
    return "MySQL Unknown"


def _parse_text_banner(data: bytes, is_telnet: bool = False) -> str:
    raw = _strip_telnet_iac(data) if is_telnet else data
    text = _clean_printable(raw.decode("utf-8", errors="ignore"))
    if not text:
        return "No banner"

    for line in text.splitlines():
        if line.lower().startswith("server:"):
            header_val = line.split(":", 1)[1].strip()
            if header_val:
                return header_val

    for line in text.splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned

    return "No banner"


def grab_banner(target: str, port: int, timeout: float = 1.5) -> str | None:
    if port in SMB_PORTS:
        return grab_smb_banner(target, port=port, timeout=timeout)

    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            is_http = port in HTTP_PORTS
            if is_http:
                request = f"HEAD / HTTP/1.0\r\nHost: {target}\r\nConnection: close\r\n\r\n"
                sock.sendall(request.encode("ascii", errors="ignore"))

            data = _read_socket_data(sock, stop_on_http_headers=is_http)
            if not data:
                return "No banner"

            if port == MYSQL_PORT:
                return _parse_mysql_banner(data)

            return _parse_text_banner(data, is_telnet=(port == TELNET_PORT))

    except OSError:
        return None