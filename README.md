# Katana Burp Extension

A Burp Suite extension that integrates [ProjectDiscovery's Katana](https://github.com/projectdiscovery/katana) web crawler, routing all discovered traffic through Burp's proxy for analysis.

---

## Features

- Launch a Katana crawl directly from Burp Suite
- All crawled requests are automatically proxied through Burp (visible in Proxy history, Site Map, and Scanner)
- Clean dark-themed UI matching Burp's aesthetic
- Real-time results table with URL, HTTP method, status code, content-type, and source
- Live log console showing crawler output
- Regex filtering of results
- Export results to JSON or plain-text
- Right-click context menu: **Copy URL**, **Send to Repeater**, **Send to Active Scan**
- Configurable depth, concurrency, rate-limit, timeout, scope regex, JS crawling, and headless mode

---

## Requirements

| Requirement | Notes |
|---|---|
| Burp Suite Pro / Community | Tested on 2023.x+ |
| Python 2.7 via Jython | Burp extensions use Jython |
| Jython standalone JAR | Download from [jython.org](https://www.jython.org/download) |
| Katana | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |

---

## Installation

### 1. Install Katana

```bash
go install github.com/projectdiscovery/katana/cmd/katana@latest
```

Verify it is on your PATH:

```bash
katana -version
```

### 2. Configure Jython in Burp

1. Download the **Jython standalone JAR** from https://www.jython.org/download
2. In Burp: **Extensions → Python Environment**
3. Set **Python environment → Jython standalone JAR file** to your downloaded JAR

### 3. Load the Extension

1. In Burp: **Extensions → Installed → Add**
2. Set **Extension type** to `Python`
3. Browse to `katana_burp.py`
4. Click **Next** — the **Katana** tab will appear in Burp

---

## Usage

1. Open the **Katana** tab in Burp Suite
2. Enter the **Target URL** (e.g. `https://example.com`)
3. Confirm the **Burp Proxy** address (default: `http://127.0.0.1:8080`)
4. Adjust crawler options as needed:
   - **Depth** — how many link-hops deep to crawl (default: 3)
   - **Concurrency** — parallel requests (default: 10)
   - **Rate Limit** — max requests/second (default: 150)
   - **Timeout** — per-request timeout in seconds (default: 10)
   - **Scope Regex** — restrict crawling to URLs matching this pattern
   - **JavaScript crawl** — parse and follow JS-discovered endpoints
   - **Headless mode** — use a headless Chrome browser (requires Chrome)
5. Click **▶ Start Crawl**
6. Watch discovered endpoints populate the **Results** table in real time
7. Right-click any row to **Send to Repeater** or **Send to Active Scan**

### Proxy Architecture

```
Katana  ──proxy──►  Burp (127.0.0.1:8080)  ──►  Target
```

Katana is started with `-proxy http://127.0.0.1:8080`, so every HTTP request made by the crawler passes through Burp. This means:
- All requests appear in **Proxy → HTTP History**
- Endpoints are added to the **Target → Site Map**
- You can run the active scanner against any discovered endpoint

---

## Configuration Reference

| Option | Katana Flag | Default |
|---|---|---|
| Depth | `-d` | 3 |
| Concurrency | `-c` | 10 |
| Rate Limit | `-rl` | 150 |
| Timeout | `-timeout` | 10s |
| Scope Regex | `-fs` | *(none)* |
| JavaScript crawl | `-jc` | enabled |
| Headless mode | `-headless` | disabled |
| Output format | `-jsonl -silent` | always set |

---

## Troubleshooting

**Katana not found**  
Make sure `katana` is on your system PATH, or enter the full binary path in the **Binary** field (e.g. `/home/user/go/bin/katana`).

**No results appearing**  
Check the **Log** tab for error output. Common causes:
- Katana binary not found → fix the binary path
- Target is unreachable → verify network access
- Proxy misconfigured → confirm Burp is listening on the shown address

**SSL/TLS errors in Katana**  
Katana needs to trust Burp's CA certificate. Export the Burp CA cert (**Proxy → Options → Export CA Certificate**) and add it to your system trust store, then set `BURP_CA` env var or use `-proxy-ca-file` if your Katana version supports it.

**Headless mode fails**  
Headless crawling requires Google Chrome or Chromium installed. Katana will print an error in the Log tab if it cannot find a browser.

---

## License

MIT
