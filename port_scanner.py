"""
Simple port scanner
The idea: knock on a computer's doors and see which ones are open.

Try it on your own computer first: 127.0.0.1
Never scan other people's computers without permission.
"""

import socket


def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Try to connect to a single port. If the connection works, it is open."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        # connect_ex returns 0 if the connection succeeded, an error code if it failed
        result = s.connect_ex((host, port))
        return result == 0
    except Exception:
        return False
    finally:
        s.close()


def scan_host(host: str, ports):
    """Scan a list of ports on one computer."""
    print(f"Scanning {host} ...")
    print()
    open_ports = []
    for port in ports:
        is_open = scan_port(host, port)
        status = "open" if is_open else "closed"
        print(f"Port {port}: {status}")
        if is_open:
            open_ports.append(port)
    print()
    if open_ports:
        print(f"Open ports: {open_ports}")
    else:
        print("No open ports found in the list we tried.")
    return open_ports


# The most common ports we try first
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080]


if __name__ == "__main__":
    print("=== Simple Port Scanner ===")
    print("We will scan your own computer: 127.0.0.1")
    print()
    scan_host("127.0.0.1", COMMON_PORTS)
    print()
    print("You can later change the host to a computer on your network,")
    print("but only with its owner's permission. Remember: scanning without")
    print("permission is unethical and can be illegal.")
