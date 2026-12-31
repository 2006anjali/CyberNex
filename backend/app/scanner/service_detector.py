
import socket
import ssl


def detect_service(target: str, port: int, timeout: float = 2.0):
    """
    Identify common services on an authorized local target.
    Collect basic service banners where available.
    """

    result = {
        "port": port,
        "protocol": "TCP",
        "service": "Unknown",
        "banner": None,
        "version": None,
        "status": "Unknown"
    }

    try:
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as sock:

            sock.settimeout(timeout)

            # SSH service detection
            if port == 22:
                result["service"] = "SSH"
                result["status"] = "Detected"

                try:
                    banner = sock.recv(1024).decode(
                        "utf-8", errors="replace"
                    ).strip()

                    result["banner"] = banner

                except OSError:
                    pass

            # HTTP service detection
            elif port in (80, 8000, 8080):
                result["service"] = "HTTP"

                try:
                    sock.sendall(
                        b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"
                    )

                    banner = sock.recv(2048).decode(
                        "utf-8", errors="replace"
                    )

                    result["banner"] = banner.splitlines()[0] if banner else None
                    result["status"] = (
                        "Detected" if banner else "Connected"
                    )

                except OSError:
                    result["status"] = "Connected"

            # HTTPS / TLS detection
            elif port == 443:
                result["service"] = "HTTPS"

                try:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE

                    with context.wrap_socket(
                        sock,
                        server_hostname=target
                    ) as tls_sock:
                        result["banner"] = (
                            f"TLS {tls_sock.version()}"
                        )
                        result["status"] = "Detected"

                except (OSError, ssl.SSLError):
                    result["status"] = "Connected"

            else:
                result["status"] = "Connected"

    except (OSError, socket.timeout):
        result["status"] = "Connection unavailable"

    return result
