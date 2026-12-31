
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


def scan_port(target: str, port: int, timeout: float = 1.0):
    """
    Check the TCP connection status of a single port.
    """

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))

            if result == 0:
                status = "open"
            elif result == 10061:
                status = "closed"
            else:
                status = "filtered_or_no_response"

            return {
                "port": port,
                "status": status
            }

    except socket.timeout:
        return {
            "port": port,
            "status": "filtered_or_no_response"
        }

    except OSError as error:
        return {
            "port": port,
            "status": "error",
            "message": str(error)
        }


def scan_ports(target: str, ports: list[int]):
    """
    Scan multiple TCP ports using a thread pool.
    """

    results = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        futures = [
            executor.submit(scan_port, target, port)
            for port in ports
        ]

        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda item: item["port"])
