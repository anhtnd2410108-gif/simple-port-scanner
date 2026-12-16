import socket
from datetime import datetime

# Dictionary of common ports and their default service names
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
}


def scan_port(ip_address, port):
    """Check if a single TCP port is open on the target IP."""
    # Create a TCP socket (AF_INET = IPv4, SOCK_STREAM = TCP)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Wait at most 0.5 seconds so closed/filtered ports don't freeze the scan
    sock.settimeout(0.5)

    try:
        # connect_ex returns 0 when the connection succeeds (port is open)
        result = sock.connect_ex((ip_address, port))
        return result == 0
    except socket.error:
        return False
    finally:
        # Always close the socket after checking
        sock.close()


def main():
    print("=" * 45)
    print("       SIMPLE PORT SCANNER (BASIC)       ")
    print("=" * 45)
    print("Note: Only scan your own machine or authorized systems.\n")

    # 1. Get the target host (default is localhost for safe testing)
    target = input("Enter IP or hostname (Press Enter for 127.0.0.1): ").strip()
    if target == "":
        target = "127.0.0.1"

    # Convert hostname (e.g., localhost) into an IPv4 address
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"Error: Could not resolve host '{target}'.")
        return

    # 2. Get the port range to scan
    try:
        start_input = input("Start port (Enter = 1): ").strip()
        end_input = input("End port (Enter = 1024): ").strip()

        start_port = int(start_input) if start_input else 1
        end_port = int(end_input) if end_input else 1024

        if start_port < 1 or end_port > 65535 or start_port > end_port:
            print("Error: Ports must be between 1 and 65535, and start <= end.")
            return
    except ValueError:
        print("Error: Please enter valid integer port numbers.")
        return

    print(f"\nScanning {target} ({target_ip}) from port {start_port} to {end_port}...")
    start_time = datetime.now()
    open_ports = []

    # 3. Loop through each port and check if it is open
    for port in range(start_port, end_port + 1):
        if scan_port(target_ip, port):
            service = COMMON_PORTS.get(port, "Unknown")
            print(f"  [OPEN] Port {port:<5} ({service})")
            open_ports.append(port)

    # 4. Print a summary of the scan
    duration = datetime.now() - start_time
    print("-" * 45)
    print(f"Finished in {duration.total_seconds():.2f} seconds.")
    print(f"Total open ports found: {len(open_ports)}")


if __name__ == "__main__":
    main()
