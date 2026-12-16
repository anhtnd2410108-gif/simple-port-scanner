# Simple Port Scanner (Part 1/3 - Basic Version)

A beginner-friendly TCP port scanner written in pure Python using only the built-in `socket` library. Built to learn how TCP port scanning works under the hood.

## Features (Part 1/3)
- Scans a port range on a given IP address or hostname (defaults to `127.0.0.1`).
- Uses TCP Connect (`socket.connect_ex`) with a short `0.5s` timeout.
- Maps common port numbers to service names (HTTP, SSH, FTP, RDP, MySQL, etc.).
- Prints total open ports found and scan duration.

## How to Run
Open the terminal in VS Code (`Ctrl + ~`) and run:

```bash
python port_scanner.py
```

Press `Enter` to use the default values, or enter your own IP and port range on your local machine.

## Next Steps for CV Roadmap (Parts 2/3 & 3/3)
1. **Part 2/3 (Speed):** Use `threading` to scan 1,000+ ports in a few seconds instead of one by one.
2. **Part 3/3 (Banner Grabbing & Reports):** Read service banners and export scan results to a `.json` or `.txt` file.

> **Disclaimer:** Only use this tool on your own devices (`127.0.0.1`) or in authorized lab environments.
