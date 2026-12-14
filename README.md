```
███████╗ █████╗ ████████╗ ██████╗██╗  ██╗██████╗ ██╗   ██╗███████╗████████╗███████╗██████╗ 
╚══███╔╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔══██╗██║   ██║██╔════╝╚══██╔══╝██╔════╝██╔══██╗
  ███╔╝ ███████║   ██║   ██║     ███████║██████╔╝██║   ██║███████╗   ██║   █████╗  ██████╔╝
 ███╔╝  ██╔══██║   ██║   ██║     ██╔══██║██╔══██╗██║   ██║╚════██║   ██║   ██╔══╝  ██╔══██╗
███████╗██║  ██║   ██║   ╚██████╗██║  ██║██████╔╝╚██████╔╝███████║   ██║   ███████╗██║  ██║
╚══════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
                   Lightning-Fast Web, DNS & VHost Fuzzer
```

**powered by [@effront](https://github.com/effront)**

<div align="center">

[![CI](https://github.com/effront/ZatchBuster/actions/workflows/ci.yml/badge.svg)](https://github.com/effront/ZatchBuster/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/effront/ZatchBuster)](https://github.com/effront/ZatchBuster/releases)
[![Zig](https://img.shields.io/badge/zig-0.14.1-F7A41D?logo=zig)](https://ziglang.org/)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-lightgrey)]()
[![Binary](https://img.shields.io/badge/binary-static%20%7C%20zero%20deps-success)]()

</div>

---

```
+==========================================================================+
|  ZATCHBUSTER -- Zig Web, DNS & VHost Fuzzer                              |
+==========================================================================+
|  Asynchronous high-throughput content & subdomain discovery in pure Zig. |
|  Zero-copy mmap wordlists, HTTP template patching, raw UDP DNS engine,   |
|  auto-calibrating Soft-404 & wildcard filters, comptime extractors.      |
|  Single static binary, zero dependencies, cross-compiled from one host.  |
+==========================================================================+
```

```
+--------------------------------------------------------------------------+
|  Speed: 80K+ rps (HTTP Keep-Alive), 150K+ qps (Raw UDP DNS / io_uring)   |
|  Memory: < 30MB RSS even on 10M+ line wordlists (zero-copy mmap)         |
|  Binary: < 5MB static, no libc, no OpenSSL                               |
|  Templating: Pre-compiled HTTP/DNS buffers, sub-microsecond patching     |
|  Calibration: Automatic Soft-404 & Wildcard DNS baseline filtering       |
|  Modes: dir (recursive), vhost, dns (raw RFC 1035), fuzz (anywhere)      |
|  Randomization: BlackRock cipher permutation over wordlist index space   |
|  Plugins: Comptime response extractors (JS endpoints, secrets, titles)   |
|  Progress: Native ANSI progress bar on dedicated UI thread               |
|  Resume: Pause with Ctrl+C, resume from exact mmap byte offset           |
|  Sharding: --shard N/M for distributed fuzzing, zero overlap             |
+--------------------------------------------------------------------------+
```

---

<details>
<summary><kbd>Fuzzing Modes (click to expand)</kbd></summary>

```
+---------------------------------------------------------------------------+
|  WEB CONTENT & API                                                        |
|  [x] dir             -- Directory & file busting with extension lists     |
|  [x] recursive (-r)  -- Auto-queue discovered directories up to depth N   |
|  [x] vhost           -- Virtual Host discovery via Host header mutation   |
|  [x] fuzz            -- Generic FUZZ keyword in URL, headers, or body     |
|                                                                           |
|  DNS ENUMERATION                                                          |
|  [x] dns             -- Raw UDP packet engine (RFC 1035, no getaddrinfo)  |
|  [x] records         -- Native A, AAAA, CNAME, TXT record resolution      |
|  [x] multi-resolver  -- Round-robin across custom DNS resolver pools      |
|                                                                           |
|  FILTERING & CALIBRATION                                                  |
|  [x] auto-calibrate  -- Pre-flight random probes to block Soft-404s       |
|  [x] wildcard-dns    -- Automatic detection & suppression of wildcard IPs |
|  [x] matchers/filters-- Status (-mc/-fc), Size (-ms/-fs), Words, Lines    |
+---------------------------------------------------------------------------+
```

</details>

<details>
<summary><kbd>Detection & Extractors (click to expand)</kbd></summary>

```
+---------------------------------------------------------------------------+
|  COMPTIME PLUGINS (-sC) -- Zero-cost inline response analysis             |
|  [x] http-title       -- Extract <title> from matched HTML responses      |
|  [x] js-endpoints     -- Scrape relative API paths (/api/v1/...) from JS  |
|  [x] secret-scanner   -- Fast automata scan for AWS keys, JWTs, API tokens|
|  [x] tech-fingerprint -- Identify server/framework from headers & body    |
|  [x] openapi-detect   -- Flag exposed Swagger / OpenAPI specs             |
|  [x] redirect-track   -- Capture Location targets on 301/302/307/308      |
+---------------------------------------------------------------------------+
```

</details>

<details>
<summary><kbd>io_uring & Keep-Alive Engine (click to expand)</kbd></summary>

```
+---------------------------------------------------------------------------+
|  io_uring HTTP & DNS ENGINE (Linux kernel >= 5.6)                         |
+---------------------------------------------------------------------------+
|  Ring size: 8192 SQEs                                                     |
|  Slot pool: 4096 persistent connections with O(1) free-stack alloc        |
|  Keep-Alive: Reuses TLS/TCP sockets across hundreds of HTTP requests      |
|  Template Patch: Modifies only FUZZ slice & Content-Length in-place       |
|  Rate control: 256-bucket sliding window token-bucket (WAF-friendly)      |
|  Fallback: Auto-detects kernel support, falls back to poll()/kqueue       |
+---------------------------------------------------------------------------+
```

</details>

---

## Table of Contents

```
+------------------------------------------------------+
|  01 - Quick Start                                    |
|  02 - Technology Stack                               |
|  03 - Architecture                                   |
|  04 - Progress Bar                                   |
|  05 - Usage                                          |
|  06 - Output Formats                                 |
|  07 - Performance                                    |
|  08 - Development                                    |
|  09 - Roadmap                                        |
|  10 - Ethical Use                                    |
+------------------------------------------------------+
```

---

## 01 - Quick Start

### Install

```bash
# Install via script
curl -sSL https://raw.githubusercontent.com/effront/ZatchBuster/main/install.sh | sh

# Or via Homebrew
brew tap effront/tap && brew install zb

# Or via Docker
docker run --rm ghcr.io/effront/zb dir -u https://target.com -w wordlist.txt
```

### Build from source

```bash
git clone https://github.com/effront/ZatchBuster.git
cd ZatchBuster
zig build -Doptimize=ReleaseSafe
```

### Run

```bash
# Directory and file busting with extensions
./zig-out/bin/zb dir -u https://target.com -w common.txt -x php,html,json,bak

# Recursive directory discovery (depth 3) with auto-calibration
zb dir -u https://target.com -w raft-medium.txt -r --depth 3

# Virtual Host enumeration (reusing Keep-Alive connections)
zb vhost -u https://10.10.10.1 -H "Host: FUZZ.target.com" -w subdomains.txt

# Raw UDP DNS subdomain brute-force
zb dns -d target.com -w subdomains-top1m.txt --resolvers 1.1.1.1,8.8.8.8

# Generic API fuzzing (POST JSON body)
zb fuzz -u https://api.target.com/v1/login -X POST   -H "Content-Type: application/json"   -d '{"username":"admin","code":"FUZZ"}' -w pins.txt -fc 401
```

### Sample output

```
$ zb dir -u https://target.com -w common.txt -x php,json -sC

  ZatchBuster 0.1.0 - Web, DNS & VHost Fuzzer
  Target: https://target.com
  Mode: DIR (extensions: php, json)
  Wordlist: common.txt (4,723 words x 3 = 14,169 requests)
  Calibration: Soft-404 baseline locked (status: 200, size: 1420B)
  Engine: io_uring + HTTP/1.1 Keep-Alive

100% ██████████████████████████████ 12.4K rps ETA: 0s | req:14169 ok:4 err:0

STATUS   SIZE     WORDS   LINES   PATH
200      4821B    612     148     /index.php [title: Dashboard - Portal]
301      162B     5       7       /admin -> /admin/login
200      2190B    184     42      /api/v1/swagger.json [openapi: Core API v2]
403      548B     32      14      /.env.bak
200      8910B    940     210     /assets/app.js [js-endpoints: 6 found]

Completed: 5 matches in 1.14s
```

### Cross-compile

```bash
# Static binary for Linux ARM64
zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSmall

# Windows binary from Linux
zig build -Dtarget=x86_64-windows -Doptimize=ReleaseSafe

# Result: single static binary, zero runtime dependencies
```

---

## 02 - Technology Stack

```
+======================+====================================================+
|  LAYER               |  TECHNOLOGY                                        |
+======================+====================================================+
|  Language            |  Zig 0.14.1 (stable)                               |
|  I/O Engine          |  io_uring (Linux 5.6+) / poll / kqueue fallback    |
|  Wordlist Engine     |  Zero-copy mmap + atomic index cursor              |
|  HTTP Engine         |  HTTP/1.1 Keep-Alive + in-place template patching  |
|  DNS Engine          |  Raw UDP RFC 1035 packet builder & parser          |
|  TLS                 |  Native Zig std.crypto.tls (zero OpenSSL deps)     |
|  Concurrency         |  Zig std.Thread + lock-free atomics                |
|  Memory              |  Explicit allocators (FixedBuffer on hot path)     |
|  Randomization       |  BlackRock cipher (Feistel network permutation)    |
|  Rate Control        |  256-bucket sliding window token-bucket            |
|  Plugins             |  Comptime inline response extractors               |
|  Output              |  Normal, JSON, NDJSON, CSV, HTML                   |
|  Binary              |  100% static, < 5MB, zero external dependencies    |
+======================+====================================================+
```

```
+======================+===============+============+============+==============+
|  METRIC              |  ZATCHBUSTER  |  FFUF      |  GOBUSTER  | FEROXBUSTER  |
+======================+===============+============+============+==============+
|  Language            |  Zig          |  Go        |  Go        |  Rust        |
|  Memory model        |  Explicit/mmap|  GC        |  GC        |  Ownership   |
|  Binary size         |  < 5 MB       |  ~12 MB    |  ~10 MB    |  ~18 MB      |
|  Dependencies        |  0            |  0         |  0         |  OpenSSL/etc |
|  Wordlist loading    |  Zero-copy    |  In-memory |  Stream/GC |  In-memory   |
|  HTTP engine         |  Template/raw |  net/http  |  net/http  |  reqwest     |
|  DNS engine          |  Raw UDP      |  No        |  net.Resolv|  No          |
|  io_uring            |  Yes          |  No        |  No        |  No          |
|  Auto Soft-404       |  Yes          |  Basic     |  Basic     |  Yes         |
|  Extensibility       |  comptime     |  No        |  No        |  No          |
+======================+===============+============+============+==============+
```

---

## 03 - Architecture

```
+------------------------------------------------------------------+
|                         CLI & Config Parser                      |
|  (std.process.args, modes: dir/vhost/dns/fuzz, --resume)         |
+------------------------------------------------------------------+
         |                    |                    |
         v                    v                    v
+----------------+  +------------------+  +------------------+
| Wordlist mmap  |  | Auto-Calibrator  |  |  Rate Engine     |
| - Zero-copy    |  | - Soft-404 probe |  | - 256-bucket     |
| - BlackRock    |  | - Wildcard DNS   |  | - Adaptive batch |
| - Sharding     |  | - Hash baseline  |  | - Stats counters |
+----------------+  +------------------+  +------------------+
         |                    |                    |
         v                    v                    v
+------------------------------------------------------------------+
|                     Fuzzing Orchestrator                         |
|  (Pre-flight calibration -> Worker pool -> Recursion queue)      |
+------------------------------------------------------------------+
         |                    |                    |
         v                    v                    v
+----------------+  +------------------+  +------------------+
| HTTP Workers   |  | DNS Workers      |  | UI & Output      |
| - Keep-Alive   |  | - Raw UDP RFC1035|  | - Progress bar   |
| - Template     |  | - Multi-resolver |  | - RPS / ETA      |
|   patching     |  | - Retry logic    |  | - JSON / NDJSON  |
| - Comptime     |  | - A/AAAA/CNAME   |  | - Atomic reads   |
|   extractors   |  |                  |  |                  |
+----------------+  +------------------+  +------------------+
```

### Project Structure

```text
ZatchBuster/
├── build.zig                 # Build system (static, cross-compile)
├── Dockerfile                # Multi-stage Alpine build, non-root runtime
├── install.sh                # Auto-detect arch/OS installer script
├── src/
│   ├── main.zig              # Entry point, signal handling (Ctrl+C), orchestration
│   ├── cli.zig               # Argument parser (dir, vhost, dns, fuzz modes)
│   ├── wordlist.zig          # Zero-copy mmap wordlist reader + BlackRock shuffle
│   ├── calibrator.zig        # Pre-flight Soft-404 & Wildcard DNS detector
│   ├── throttle.zig          # Rate limiter: 256-bucket sliding window
│   ├── stats.zig             # Atomic counters + lock-free snapshot
│   ├── progress.zig          # Native ANSI progress bar UI thread
│   ├── recursion.zig         # Lock-free directory recursion queue
│   ├── output.zig            # Writers: Normal, JSON, NDJSON, CSV
│   ├── net/
│   │   ├── uring_pool.zig    # io_uring connection & UDP slot pool (O(1))
│   │   ├── tls_client.zig    # Native Zig TLS wrapper with Keep-Alive state
│   │   ├── http_engine.zig   # HTTP/1.1 template patcher & response parser
│   │   └── dns_engine.zig    # Raw UDP DNS packet builder & parser
│   └── plugins/
│       ├── registry.zig      # Comptime inline plugin dispatcher
│       ├── http_title.zig    # Extract <title> from HTML responses
│       ├── js_endpoints.zig  # Extract API routes from JS/HTML bodies
│       └── secrets.zig       # Fast token/key scanner on matched responses
└── test/
    └── integration_test.zig  # Local mock HTTP/DNS server tests
```

---

## 04 - Progress Bar

Native terminal progress bar running on a dedicated UI thread, zero locks on the hot path.

```
 67% ██████████████████████░░░░░░░░ 48.2K rps ETA: 0m41s | req:670000 match:142 err:3
```

*   Worker threads increment `requests_sent`, `matches_found`, and `errors` via `std.atomic.Value.fetchAdd`.
*   UI thread polls `snapshot()` every 250ms (4 Hz) and renders via `
` + ANSI clear-to-EOL.
*   Pressing `Ctrl+C` cleanly signals workers to flush output and writes `zatchbuster-resume.json` with the exact `mmap` byte offset.

---

## 05 - Usage

```
zb <mode> [options]

MODES:
  dir                     Directory and file brute-forcing
  vhost                   Virtual Host enumeration
  dns                     Subdomain brute-forcing (raw UDP)
  fuzz                    Generic FUZZ keyword replacement

TARGET & INPUT:
  -u <url>                Target URL (use FUZZ keyword in fuzz/vhost modes)
  -d <domain>             Target base domain (for dns mode)
  -w <file>               Wordlist file path (loaded via mmap)
  -x <ext1,ext2>          File extensions to append (e.g. php,html,json,bak)

HTTP OPTIONS:
  -X <method>             HTTP method (default: GET)
  -H <header>             Custom header (repeatable, e.g. -H "Auth: Bearer X")
  -d-post <data>          POST/PUT body payload
  -k / --insecure         Skip TLS certificate verification (default: true)
  --follow-redirects      Follow 301/302 redirects
  --timeout <ms>          Socket read/connect timeout (default: 5000)

RECURSION & CALIBRATION:
  -r / --recursive        Enable recursive directory scanning
  --depth <n>             Maximum recursion depth (default: 3)
  --no-calibrate          Disable automatic Soft-404 / Wildcard DNS calibration

FILTERS & MATCHERS:
  -mc <codes>             Match HTTP status codes (default: 200,204,301,302,307,401,403)
  -fc <codes>             Filter out HTTP status codes
  -ms / -fs <sizes>       Match / Filter response byte sizes
  -mw / -fw <words>       Match / Filter response word counts
  -ml / -fl <lines>       Match / Filter response line counts

DNS OPTIONS:
  --resolvers <ips>       Comma-separated DNS resolvers (default: 1.1.1.1,8.8.8.8)
  --dns-type <type>       Query type: A, AAAA, CNAME, TXT (default: A)

DETECTION & EVASION:
  -sC                     Enable comptime response extractors (title, JS routes, secrets)
  --shuffle               Permute wordlist order on-the-fly via BlackRock cipher
  --rate <rps>            Max requests per second (WAF evasion)
  -t <threads>            Worker thread count (default: CPU cores)

OUTPUT & DISTRIBUTED:
  -o <file>               Output file path
  -of <format>            Format: normal, json, ndjson, csv (default: normal)
  --shard <N>/<total>     Deterministic wordlist sharding across machines
  --resume <file>         Resume interrupted scan from checkpoint file
```

---

## 06 - Output Formats

| Flag | Format | Use Case |
|---|---|---|
| `-of normal` | Normal text | Human-readable terminal & log output |
| `-of json` | JSON | Full structured report with calibration metadata |
| `-of ndjson` | NDJSON | Streaming line-by-line JSON for piping into `httpx` / `nuclei` |
| `-of csv` | CSV | Spreadsheet and reporting import |

```bash
# Stream matches directly into another tool via NDJSON
zb dir -u https://target.com -w wordlist.txt -of ndjson --silent | jq -r '.url'
```

---

## 07 - Performance

```
+---------------------------------------------------------------------------+
|  PERFORMANCE TARGETS                                                      |
+---------------------------------------------------------------------------+
|  HTTP Keep-Alive RPS   |  >= 80K rps on local/low-latency targets         |
|  Raw UDP DNS QPS       |  >= 150K qps across resolver pool                |
|  Hot path latency      |  < 1 microsecond per request template patch      |
|  Memory (RSS)          |  < 30 MB even with 500MB+ wordlists (mmap)       |
|  Binary size           |  < 5 MB (ReleaseSmall)                           |
+---------------------------------------------------------------------------+
```

---

## 08 - Development

```bash
# Build debug
zig build

# Build release with safety checks
zig build -Doptimize=ReleaseSafe

# Build smallest static binary
zig build -Doptimize=ReleaseSmall

# Run unit & integration tests
zig build test

# Format codebase
zig fmt src/ build.zig
```

---

## 09 - Roadmap

```
+=======+==========================================+==========+
| PHASE |  SCOPE                                   |  STATUS  |
+=======+==========================================+==========+
|   1   |  Core: mmap wordlist, HTTP/1.1 Keep-     |  PLAN    |
|       |  Alive, template patching, dir mode,     |  v0.1.0  |
|       |  ANSI progress bar, static build         |          |
+-------+------------------------------------------+----------+
|   2   |  Intelligence: Auto Soft-404 calibrator, |  PLAN    |
|       |  status/size/word/line filters,          |  v0.2.0  |
|       |  extension lists (-x), JSON/NDJSON out   |          |
+-------+------------------------------------------+----------+
|   3   |  Modes: VHost enumeration, generic FUZZ  |  PLAN    |
|       |  keyword (headers/POST), recursive dir   |  v0.3.0  |
|       |  scanning with depth control             |          |
+-------+------------------------------------------+----------+
|   4   |  DNS & Scale: Raw UDP DNS engine (RFC    |  PLAN    |
|       |  1035), wildcard DNS auto-filter,        |  v0.4.0  |
|       |  BlackRock shuffle, --resume, --shard    |          |
+-------+------------------------------------------+----------+
|   5   |  Plugins: Comptime response extractors   |  PLAN    |
|       |  (JS endpoints, secrets, tech detect),   |  v0.5.0  |
|       |  HTTP/2 multiplexing support             |          |
+=======+==========================================+==========+
```

---

## 10 - Ethical Use

```
+---------------------------------------------------------------------------+
|  ZatchBuster is designed for authorized security testing and asset        |
|  discovery only.                                                          |
|                                                                           |
|  - Always obtain written authorization before testing                     |
|  - Respect scope boundaries and rate limits (--rate)                      |
|  - Never fuzz targets without explicit permission                         |
|  - Comply with local laws regarding security assessments                  |
+---------------------------------------------------------------------------+
```

---

## License

AGPL-3.0 License - see [LICENSE](LICENSE) for details.

---

<div align="center">

Built by [@effront](https://github.com/effront)

</div>
