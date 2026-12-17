# Simple Port Scanner

A beginner-friendly TCP port scanner written in pure Python using only built-in standard libraries (`socket`, `concurrent.futures`, `json`, `datetime`).

## Features (All 3 Parts Complete)
1. **Basic TCP Scanning:** Checks open ports on an IP address or hostname (defaults to `127.0.0.1`) and maps common ports to service names.
2. **Fast Multithreading:** Uses `ThreadPoolExecutor` (`100` worker threads) to scan 1,000+ ports in just a few seconds.
3. **Banner Grabbing & JSON Report:** Reads service banners from open ports and saves the scan results to `scan_report.json`.

## How to Run
Open the terminal in VS Code (`Ctrl + ~`) and run:

```bash
python port_scanner.py
```

Press `Enter` to use the default values (`127.0.0.1`, ports `1–1024`), or enter your own IP and port range on your local machine.

## Sample Output
```text
Scanning 127.0.0.1 (127.0.0.1) from port 1 to 1024...
  [OPEN] Port 80    (HTTP) - HTTP/1.1 200 OK
--------------------------------------------------
Finished in 5.42 seconds.
Total open ports found: 1
Report saved to: scan_report.json
```

> **Disclaimer:** Only use this tool on your own devices (`127.0.0.1`) or in authorized lab environments.
