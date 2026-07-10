# 🚀 DirEnum
### Professional Directory & File Enumeration Tool

<p align="center">

![Python](https://img.shields.io/badge/Python-3.7+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![Version](https://img.shields.io/badge/Version-1.0-orange)
![Status](https://img.shields.io/badge/Status-Active-success)

</p>

<p align="center">
Fast • Multi-threaded • Beautiful Terminal UI • Recursive • Smart Filtering • Single File
</p>

---

## 📖 Overview

**DirEnum** is a fast, multi-threaded HTTP directory and file enumeration tool inspired by **Gobuster**, **Feroxbuster**, and **Dirsearch**.

Designed for:

- 🛡️ Penetration Testers
- 🐞 Bug Bounty Hunters
- 🎯 CTF Players
- 🔐 Security Researchers

DirEnum discovers hidden directories, files, API endpoints, backup files, and administrative interfaces quickly while providing a clean real-time terminal dashboard.

---

# ✨ Features

## ⚡ Performance

- Multi-threaded scanning
- Up to **500 concurrent threads**
- Connection pooling
- Retry mechanism
- High-speed enumeration
- Low memory usage
- Queue-based architecture

---

## 🎨 Beautiful Terminal UI

- Live dashboard
- Progress bars
- Real-time statistics
- Requests/sec counter
- ETA calculation
- Colored status codes
- Clean scrolling output
- Last discovered results table

---

## 🔎 Enumeration

- Directory brute forcing
- File brute forcing
- Extension support
- Recursive scanning
- Custom recursion depth
- Duplicate detection
- URL normalization

---

## 🎯 Smart Filtering

Filter by:

- Status code
- Content length
- Regex
- Include / Exclude responses
- Wildcard detection
- Soft 404 detection

---

## 🌐 HTTP Features

- HTTPS support
- HTTP support
- Redirect handling
- Proxy support
- Cookies
- Custom headers
- Random User-Agent
- SSL verification disable
- Request timeout
- Request delay

---

## 💾 Output

- TXT
- JSON
- Live result saving
- Scan summary

---

## 🛡️ Robust Error Handling

Gracefully handles

- SSL errors
- Timeouts
- Connection failures
- Invalid URLs
- Invalid wordlists
- Ctrl+C
- Broken connections

---

# 📦 Installation

## Requirements

- Python **3.7+**
- pip

Install dependencies

```bash
pip install requests rich
```

Optional

```bash
pip install fake-useragent
```

Clone repository

```bash
git clone https://github.com/yourusername/DirEnum.git

cd DirEnum
```

Or simply download

```
direnum.py
```

---

# 🚀 Usage

Basic syntax

```bash
python3 direnum.py -u <TARGET_URL> -w <WORDLIST>
```

---

## Basic Scan

```bash
python3 direnum.py \
-u https://example.com \
-w wordlists/common.txt
```

---

## Scan with Extensions

```bash
python3 direnum.py \
-u https://example.com \
-w wordlists/raft.txt \
-t 100 \
-x php,bak,txt
```

---

## Recursive Scan

```bash
python3 direnum.py \
-u https://example.com \
-w wordlists/common.txt \
-r \
--recursion-depth 2
```

---

## Filter Status Codes

```bash
python3 direnum.py \
-u https://example.com \
-w admin.txt \
--status 200,301,302 \
--exclude-status 403
```

---

## Using Proxy

```bash
python3 direnum.py \
-u https://example.com \
-w common.txt \
--proxy http://127.0.0.1:8080
```

---

## Custom Header

```bash
python3 direnum.py \
-u https://example.com \
-w api.txt \
-H "Authorization: Bearer TOKEN"
```

---

## Save Results

```bash
python3 direnum.py \
-u https://example.com \
-w common.txt \
-o results.txt \
--json
```

---

# ⚙️ Command Line Options

| Argument | Description | Default |
|------------|------------|---------|
| `-u` | Target URL | Required |
| `-w` | Wordlist | Required |
| `-t` | Number of threads | 50 |
| `--timeout` | Request timeout | 10 |
| `--delay` | Delay between requests | 0 |
| `-x` | Extensions | None |
| `-r` | Recursive mode | Disabled |
| `--recursion-depth` | Max recursion depth | 3 |
| `-H` | Custom headers | None |
| `--proxy` | HTTP Proxy | None |
| `--cookies` | Cookies | None |
| `--follow-redirects` | Follow redirects | Disabled |
| `--random-agent` | Random User-Agent | Disabled |
| `--user-agent` | Custom User-Agent | Default |
| `--insecure` | Disable SSL verification | Disabled |
| `--status` | Status codes to display | 200,302 |
| `--exclude-status` | Status codes to ignore | None |
| `-o` | Output TXT file | None |
| `--json` | Export JSON | Disabled |
| `--silent` | Silent mode | Disabled |
| `--verbose` | Debug logging | Disabled |
| `--version` | Show version | — |

---

# 📊 Example Output

```
══════════════════════════════════════════════════════════

              DirEnum v1.0

 Professional Directory Enumeration Tool

══════════════════════════════════════════════════════════

Target

https://example.com

Wordlist

common.txt

Threads

100

Progress

██████████████████████░░░░░░░░░

73%

Requests

18,274

Speed

842 req/sec

Found

24

══════════════════════════════════════════════════════════

Results

[200]  2.1KB  /admin

[302]  -> /login

[403]  /backup

[401]  /private

══════════════════════════════════════════════════════════
```

---

# 🛡 False Positive Detection

Many servers return identical responses for every request (Soft 404).

DirEnum automatically detects these by:

- Sending a request to a random path
- Recording
  - Status Code
  - Response Length
  - HTML Title
- Comparing every discovered response
- Automatically ignoring wildcard responses

This greatly reduces false positives.

---

# 📄 JSON Output Example

```json
[
  {
    "path": "/admin",
    "url": "https://example.com/admin",
    "status": 200,
    "length": 12451,
    "content_type": "text/html",
    "server": "nginx",
    "redirect": null,
    "time": 0.231,
    "title": "Admin Panel"
  }
]
```

---

# 📂 Project Structure

```
DirEnum/

├── direnum.py
├── README.md
├── LICENSE
└── wordlists/
```

---

# 🔧 Development

Contributions are welcome!

Please ensure:

- PEP-8 compliant code
- Type hints
- Docstrings
- Tested before submitting

```bash
git clone https://github.com/yourusername/DirEnum.git

cd DirEnum

pip install -r requirements-dev.txt
```

---

# 📌 Roadmap

- [ ] HTTP/2 Support
- [ ] Response Similarity Detection
- [ ] HTML Report Export
- [ ] Resume Interrupted Scan
- [ ] Automatic Robots.txt Parsing
- [ ] Automatic Sitemap Parsing
- [ ] Response Hash Filtering
- [ ] Favicon Hash Detection
- [ ] Technology Detection
- [ ] CIDR Target Support

---

# 📜 License

Licensed under the **MIT License**.

See the **LICENSE** file for details.

---

# ⚠️ Disclaimer

This tool is intended **only** for:

- Authorized Security Assessments
- Bug Bounty Programs
- Educational Purposes
- CTF Competitions

Do **not** use DirEnum against systems without explicit authorization.

The authors assume **no responsibility** for misuse or damage caused by this software.

---

# 🙏 Acknowledgements

Inspired by the excellent work behind:

- ❤️ Gobuster
- ❤️ Feroxbuster
- ❤️ Dirsearch

Special thanks to the open-source security community.

---

<p align="center">

⭐ If you find this project useful, consider giving it a star!

Made with ❤️ for the cybersecurity community.

</p>
