# WebShield Pro

WebShield Pro is a local dashboard for authorized web assessments. It checks common HTTP security headers, cookies, TLS certificates, and selected paths. Optional deep scans use locally installed reconnaissance and scanning tools; optional OWASP ZAP integration runs a spider.

**Only scan systems you own or have explicit written permission to test.** Deep scans can generate substantial traffic and may take 30 minutes or longer. Review each tool's documentation and the target's rules of engagement before enabling them.

## Requirements

- Python 3
- Internet access on first run, to install Flask, Requests, and ReportLab into a project-local `.venv`
- Optional command-line tools for deep scans

### Kali Linux

Install Python and the common optional tools:

```bash
sudo apt update
sudo apt install -y python3 python3-venv whatweb dnsutils nmap ffuf dirb nikto subfinder theharvester
```

Run the dashboard from the directory containing `webshield.py`:

```bash
python3 webshield.py
```

The first run creates `.venv`, installs the Python packages, then starts the dashboard at <http://127.0.0.1:5000>. Later runs use the same command. Stop the server with Ctrl+C.

Optional ProjectDiscovery tools can be installed with Go:

```bash
sudo apt install -y golang-go
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

Ensure Go's binary directory is on `PATH`. Missing optional tools are skipped automatically.

### Windows

Install Python from [python.org](https://www.python.org/downloads/) and enable **Add python.exe to PATH**. In PowerShell, change to the directory containing `webshield.py` and run:

```powershell
py webshield.py
```

The first run creates `.venv` and installs the Python packages. Most external deep-scan tools are intended for Linux and may not be available on Windows.

## Using the dashboard

Enter a full `http://` or `https://` target URL, confirm that you are authorized to test it, and select any optional scan features. Basic scans check headers, cookies, TLS, and a short list of common paths. Deep scans invoke available local tools; the dashboard reports missing tools as skipped. Scan reports are available as PDFs, and deep-scan raw output can be downloaded as a ZIP.

ZAP spider integration can be enabled by setting `ZAP_URL` to a running ZAP API endpoint and, if configured, `ZAP_API_KEY`. Burp Suite Pro integration can be enabled with `BURP_API_URL` and `BURP_API_KEY`.

The dashboard listens only on `127.0.0.1`. Scan history is held in memory until the app stops; raw tool output is stored under `reports/`.
