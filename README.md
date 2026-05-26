# 🔓 403x - Smart 403/401 Access Control Bypass Scanner

A powerful, adaptive security testing tool for discovering authorization bypass vulnerabilities in web applications. Developed by **HIMANSHU**.

---

## 📋 Quick Info

| Property | Value |
|----------|-------|
| **Project Name** | 403x |
| **Repository** | `himanshujhuthra/403x` |
| **Repository URL** | https://github.com/himanshujhuthra/403x |
| **Version** | 1.0.0-final |
| **License** | MIT License |
| **Author** | HIMANSHU |
| **Language** | Python 3.9+ |

---

## 🎯 What is 403x?

**403x** is an intelligent security scanner that identifies and exploits authorization bypass vulnerabilities (403 Forbidden, 401 Unauthorized) through:

- ✅ **16+ Bypass Modules** (header injection, path mutation, HTTP method override, etc.)
- ✅ **Adaptive Combination Testing** (intelligently combines multiple techniques)
- ✅ **Response Fingerprinting** (accurate baseline detection)
- ✅ **Smart Payload Generation** (context-aware bypass techniques)
- ✅ **Detailed Reporting** (JSON & HTML reports)

---

## 📦 Installation

### Prerequisites

- **Python 3.9+**
- **pip** (Python package manager)
- **git**

### Option 1: Install from GitHub (Recommended)

```bash
# Clone the repository
git clone https://github.com/himanshujhuthra/403x.git
cd 403x

# Install dependencies
pip install -r requirements.txt

# Run the tool
python main.py --help
```

### Option 2: Install via pip (if published)

```bash
pip install 403x
403x --help
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

**Requirements:**
```
httpx>=0.27.0        # Async HTTP client
rich>=13.7.0         # Beautiful terminal output
pyyaml>=6.0          # YAML configuration files
```

---

## 🚀 Quick Start

### Basic Scan

```bash
python main.py -u https://target.com/admin
```

### Run All Modules

```bash
python main.py -u https://target.com/admin --all
```

### Run Specific Modules

```bash
python main.py -u https://target.com/admin \
  --header \
  --method \
  --path
```

### Advanced Options

```bash
python main.py -u https://target.com/admin \
  --all \
  --concurrency 16 \
  --rate 0 \
  --timeout 10 \
  --html \
  --output report.html
```

---

## 📚 Complete Module List

| Module | Flag | Description |
|--------|------|-------------|
| Header Injection | `--header` | Bypass via HTTP headers (X-Original-URL, X-Rewrite-URL, etc.) |
| Path Mutation | `--path` | Path canonicalization bypass (double slashes, dots, etc.) |
| HTTP Methods | `--method` | Alternative HTTP methods (POST, PUT, DELETE, PATCH, HEAD) |
| Verb Override | `--verb-override` | HTTP method override headers (X-HTTP-Method, X-Method-Override) |
| Port Bypass | `--port` | Port-based bypass techniques |
| Protocol Switch | `--protocol` | Protocol switching (HTTP/HTTPS/WebSocket) |
| HTTP Version | `--http-version` | HTTP version hints and tricks |
| Extension Fuzz | `--extension` | File extension bypass (.php, .bak, .old) |
| Case Mutation | `--case` | Case sensitivity bypass (CaSe MiXiNg) |
| Alternate Endpoint | `--alternate` | Endpoint variation techniques |
| Path Traversal | `--traversal` | Path traversal patterns (../, ..\\, etc.) |
| Semicolon Trick | `--semicolon` | Semicolon injection bypass (path;param=value) |
| Encoding | `--encode` | Payload encoding (URL, double-URL, UTF-8) |
| Query Confusion | `--query` | Query parameter manipulation |
| Host Routing | `--host` | Host header manipulation and routing bypasses |

---

## 🎮 Usage Examples

### 1. Basic Scan on Single Target

```bash
python main.py -u https://api.example.com/admin
```

**Output:**
```
[✓] Scanning https://api.example.com/admin
[+] Baseline collected (fingerprint: Apache/2.4.41)
[+] Running 156 payloads across 14 modules
[+] Found 3 potential bypasses!
```

### 2. Aggressive Scan with All Options

```bash
python main.py \
  -u https://target.com/admin \
  --all \
  --aggressive-profile \
  --combo-depth 3 \
  --combo-budget 500 \
  --html \
  --output results.html
```

### 3. Safe Profile (for sensitive targets)

```bash
python main.py \
  -u https://target.com/admin \
  --all \
  --safe-profile \
  --delay 1.0
```

### 4. Custom Headers

```bash
python main.py \
  -u https://target.com/admin \
  --all \
  --add-header "Authorization: Bearer token123" \
  --add-header "User-Agent: Mozilla/5.0"
```

### 5. Through Proxy

```bash
python main.py \
  -u https://target.com/admin \
  --all \
  --proxy http://127.0.0.1:8080
```

### 6. Export Payloads

```bash
python main.py --export-payloads ./my-payloads/
```

### 7. View Statistics

```bash
python main.py --stats
```

### 8. Health Check

```bash
python main.py --health-check
```

---

## ⚙️ Command-Line Options

```
BASIC OPTIONS:
  -u, --url URL                 Target URL to assess
  --all                         Run all modules
  --module NAME                 Run specific module (can repeat)
  
OUTPUT OPTIONS:
  --json                        Print JSON report to terminal
  --html                        Generate HTML report
  --output PATH                 Save report to file
  
PERFORMANCE OPTIONS:
  --rate RATE                   Max requests/second (default: 0, unlimited)
  --delay DELAY                 Base delay between requests (seconds)
  --concurrency N               Concurrent workers (default: 8)
  --timeout SEC                 Request timeout in seconds (default: 10)
  --safe                        Conservative pacing
  --aggressive-profile          Max performance settings
  --safe-profile                Conservative settings
  
ADAPTIVE OPTIONS:
  --combo-depth N               Combination depth: 2 or 3 (default: 2)
  --combo-budget N              Max adaptive tests (default: 200)
  --no-adaptive                 Disable adaptive testing
  
ADVANCED OPTIONS:
  --proxy URL                   HTTP proxy (http://host:port)
  --add-header 'Name: value'    Add custom header
  --dry-run                     Preview scan without executing
  
UTILITY OPTIONS:
  --help                        Show help
  --version                     Show version
  --stats                       Show payload statistics
  --health-check                Run diagnostic checks
  --export-payloads [DIR]       Export payload files
  --append-payload FILE PAYLOAD Add custom payload
  --update                      Update payloads from GitHub
  --self-update                 Update 403x to latest version
  --uninstall                   Uninstall 403x
  
DEBUG OPTIONS:
  --debug                       Enable detailed logging
  --resume PATH                 Load previous report context
  --replay PATH                 Replay evidence from report
```

---

## 📁 Project Structure

```
403x/
├── main.py                 # Entry point and main logic
├── config.py              # Configuration defaults
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── LICENSE               # MIT License
├── pyproject.toml        # Project metadata
├── install.sh            # Installation script
├── uninstall.sh          # Uninstallation script
│
├── core/                 # Core modules
│   ├── config_loader.py      # YAML config loader
│   ├── baseline.py           # Response baseline collection
│   ├── diff.py              # Response comparison
│   ├── analyzer.py          # Response analysis
│   ├── combination_engine.py # Adaptive combination logic
│   ├── confirmation.py      # Finding confirmation
│   ├── evidence.py          # Evidence collection
│   ├── errors.py            # Error handling
│   ├── fingerprint.py       # Target fingerprinting
│   ├── logger.py            # Debug logging
│   ├── output.py            # Report formatting
│   ├── payload_engine.py    # Payload generation
│   ├── payload_manager.py   # Payload management
│   ├── reporting.py         # Report generation
│   ├── requester.py         # HTTP client
│   └── scorer.py            # Finding scoring
│
├── payloads/             # Bypass technique payloads
│   ├── headers.txt          # Header-based bypasses
│   ├── methods.txt          # HTTP method bypasses
│   ├── paths.txt            # Path mutation payloads
│   ├── extensions.txt       # Extension-based bypasses
│   ├── cases.txt            # Case mutation payloads
│   ├── traversal.txt        # Path traversal patterns
│   ├── semicolon.txt        # Semicolon injection
│   ├── encodes.txt          # Encoding variations
│   ├── queries.txt          # Query parameter tricks
│   ├── hosts.txt            # Host header tricks
│   ├── ports.txt            # Port-based bypasses
│   ├── protocols.txt        # Protocol variations
│   ├── overrides.txt        # Method override headers
│   ├── combos.txt           # Combination patterns
│   └── README.md            # Payload documentation
│
└── modules/              # Expandable module directory
```

---

## 🔍 How It Works

### 1. **Baseline Collection**
   - Scans the target and captures normal response profile
   - Fingerprints the target server

### 2. **Payload Generation**
   - Generates context-aware payloads based on target fingerprint
   - Prioritizes payloads by likelihood of success

### 3. **Sequential Testing**
   - **Stage 1:** Quick bypass attempts (headers, methods)
   - **Stage 2:** Path-based modifications
   - **Stage 3:** Encoding and transformation attacks
   - **Stage 4:** Complex combinations

### 4. **Adaptive Combination**
   - If signals are detected, combines successful techniques
   - Tests multi-layer bypass combinations
   - Exponentially increases confidence in findings

### 5. **Confirmation**
   - Re-tests positive findings for false positive elimination
   - Analyzes response patterns for confirmation

### 6. **Reporting**
   - Generates detailed JSON and HTML reports
   - Includes evidence, proof, and remediation recommendations

---

## 📊 Output Examples

### Terminal Output

```
╔═══════════════════════════════════════════════════════════════╗
║           403X v1.0.0 - Access Control Bypass Scanner         ║
║                    Author: HIMANSHU                           ║
╚═══════════════════════════════════════════════════════════════╝

[*] Target: https://api.example.com/admin
[*] Fingerprint: Apache/2.4.41 (Ubuntu)
[*] Baseline Status: 403 Forbidden (1,234 bytes)

[+] CONFIRMED: X-Original-URL bypass (HIGH)
[+] POSSIBLE: Path traversal to admin (MEDIUM)
[!] INTERESTING: Case mutation bypass detected

╔═══════════════════════════════════════════════════════════════╗
║ Requests Sent: 156 | Interesting: 3 | Confirmed: 1 | Errors: 0
╚═══════════════════════════════════════════════════════════════╝
```

### JSON Report

```json
{
  "summary": {
    "target": "https://api.example.com/admin",
    "fingerprint": "Apache/2.4.41",
    "total_requests": 156,
    "interesting_findings": 3,
    "confirmed_bypasses": 1,
    "false_positives": 0,
    "duration": 24.3
  },
  "findings": [
    {
      "module": "header",
      "payload": "X-Original-URL",
      "severity": "HIGH",
      "result": "CONFIRMED_BYPASS",
      "status_change": "403 -> 200"
    }
  ]
}
```

---

## 🔧 Configuration File

Create `~/.403x/config.yaml`:

```yaml
# Scanning preferences
rate: 0
delay: 0.1
concurrency: 8
timeout: 10.0
proxy: null

# Safety settings
safe_mode: false

# Adaptive testing
combo_budget: 200
combo_depth: 2
```

---

## 🚨 Legal & Ethical

⚠️ **Important:**
- Use only on systems you own or have explicit written permission to test
- Unauthorized access to computer systems is illegal
- Unauthorized testing can result in criminal charges
- Always follow your local laws and regulations

---

## 🐛 Troubleshooting

### Issue: ModuleNotFoundError

**Solution:**
```bash
pip install -r requirements.txt
python main.py -u https://target.com --health-check
```

### Issue: No findings detected

**Solutions:**
1. Increase concurrency: `--concurrency 16`
2. Enable adaptive testing: (default, don't use `--no-adaptive`)
3. Try all modules: `--all`
4. Increase timeout: `--timeout 15`

### Issue: Too many false positives

**Solution:**
```bash
python main.py -u https://target.com \
  --all \
  --safe-profile \
  --combo-depth 2
```

---

## 📈 Performance Tips

1. **For Fast Scans:**
   ```bash
   --aggressive-profile --concurrency 16 --rate 0
   ```

2. **For Accuracy:**
   ```bash
   --safe-profile --concurrency 3 --delay 0.5
   ```

3. **For Stability:**
   ```bash
   --concurrency 4 --rate 10 --timeout 10
   ```

---

## 🔄 Update & Maintenance

### Update Payloads

```bash
python main.py --update
```

### Update Tool

```bash
python main.py --self-update
```

### Health Check

```bash
python main.py --health-check
```

---

## 📞 Support & Contact

- **GitHub Issues:** https://github.com/himanshujhuthra/403x/issues
- **Author:** HIMANSHU
- **Repository:** https://github.com/himanshujhuthra/403x

---

## 📄 License

MIT License - See LICENSE file for details

```
Copyright (c) HIMANSHU

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction...
```

---

## 🙏 Acknowledgments

Built with:
- **httpx** - Modern async HTTP client
- **rich** - Beautiful terminal rendering
- **pyyaml** - YAML configuration

---

## ✨ Features at a Glance

- 🎯 **16+ Bypass Modules** - Comprehensive attack coverage
- 🧠 **Smart Adaptive Testing** - Intelligent combination of techniques
- ⚡ **High Performance** - Concurrent request handling
- 🔍 **Smart Fingerprinting** - Context-aware payload generation
- 📊 **Detailed Reports** - JSON & HTML output formats
- 🛡️ **False Positive Detection** - Confirmation testing
- 🔄 **Extensible Payloads** - Custom payload support
- 📝 **Debug Logging** - Detailed request/response logs

---

**Version:** 1.0.0-final  
**Last Updated:** May 2025  
**Status:** ✅ Production Ready

---

*Happy bypassing! 🔓*
