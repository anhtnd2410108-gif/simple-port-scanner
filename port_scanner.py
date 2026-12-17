import json
import socket
from concurrent.futures import ThreadPoolExecutor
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


def grab_banner(sock, port):
    """Try to read a short welcome message (banner) from an open port."""
    try:
        # Web ports usually wait for the client to send a request first
        if port in (80, 8000, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")

        # Read up to 1024 bytes and convert bytes into readable text
        data = sock.recv(1024)
        banner = data.decode("utf-8", errors="ignore").strip()

        # Keep only the first line so the output stays neat
        if banner:
            return banner.splitlines()[0]
    except socket.error:
        pass

    return ""


def scan_port(ip_address, port):
    """Check one TCP port. Return a dict with port info if open, else None."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)

    try:
        result = sock.connect_ex((ip_address, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(sock, port)
            return {
                "port": port,
                "service": service,
                "banner": banner,
            }
    except socket.error:
        pass
    finally:
        sock.close()

    return None


def save_report(target, target_ip, start_port, end_port, open_ports, duration):
    """Save the scan results into a JSON file."""
    report = {
        "target": target,
        "ip_address": target_ip,
        "port_range": f"{start_port}-{end_port}",
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration_seconds": round(duration, 2),
        "open_ports": open_ports,
    }

    filename = "scan_report.json"
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    return filename


def main():
    print("=" * 50)
    print("         SIMPLE PORT SCANNER (COMPLETE)         ")
    print("=" * 50)
    print("Note: Only scan your own machine or authorized systems.\n")

    # 1. Get the target IP or hostname
    target = input("Enter IP or hostname (Press Enter for 127.0.0.1): ").strip()
    if target == "":
        target = "127.0.0.1"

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

    # 3. Scan multiple ports at the same time using a thread pool
    ports = range(start_port, end_port + 1)
    with ThreadPoolExecutor(max_workers=100) as executor:
        results = executor.map(lambda p: scan_port(target_ip, p), ports)

        for info in results:
            if info is not None:
                open_ports.append(info)
                line = f"  [OPEN] Port {info['port']:<5} ({info['service']})"
                if info["banner"]:
                    line += f" - {info['banner']}"
                print(line)

    # 4. Print summary and save JSON report
    duration = (datetime.now() - start_time).total_seconds()
    report_file = save_report(
        target, target_ip, start_port, end_port, open_ports, duration
    )

    print("-" * 50)
    print(f"Finished in {duration:.2f} seconds.")
    print(f"Total open ports found: {len(open_ports)}")
    print(f"Report saved to: {report_file}")


if __name__ == "__main__":
    main()
