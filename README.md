# 🏴 FlagFind.sh

> **CTF Flag Hunter** — A professional, nuclei/ffuf-style bash tool that automatically enumerates exposed ClickHouse databases, dumps all data, and extracts every sensitive value, flag, token, credential, and keyword from every table and column.

```
  ███████╗██╗      █████╗  ██████╗ ███████╗██╗███╗   ██╗██████╗
  ██╔════╝██║     ██╔══██╗██╔════╝ ██╔════╝██║████╗  ██║██╔══██╗
  █████╗  ██║     ███████║██║  ███╗█████╗  ██║██╔██╗ ██║██║  ██║
  ██╔══╝  ██║     ██╔══██║██║   ██║██╔══╝  ██║██║╚██╗██║██║  ██║
  ██║     ███████╗██║  ██║╚██████╔╝██║     ██║██║ ╚████║██████╔╝
  ╚═╝     ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝

  CTF Flag Hunter   v1.0.4   by amanseczx
```

---

## 📋 Tool Info

| Field | Details |
|---|---|
| **Tool Name** | FlagFind.sh |
| **Version** | v1.0.4 |
| **Author** | amanseczx |
| **Language** | Bash |
| **Target** | HTTP interface (unauthenticated) |
| **Output File** | `/tmp/flagfind_results.txt` |
| **Style** | nuclei / ffuf / subfinder inspired |

---

## ✨ Features

- **Auto database enumeration** — lists all user databases, skips system DBs
- **Full schema display** — shows column names and types for every table
- **Complete data dump** — dumps all rows as clean `column=value` format
- **Dual-strategy flag hunt:**
  - **Strategy 1** — full-row concat search (catches flags inside JSON blobs, log lines, chat messages)
  - **Strategy 2** — per-column individual keyword search for extra coverage
- **Smart deduplication** — never shows the same hit twice
- **Error handling** — detects 502, HTML errors, DB exceptions and prints `No data` instead of garbage
- **Color-coded keywords** by category (see below)
- **Animated spinner** while queries run
- **Clean final summary** — every hit listed as numbered lines, no broken tables
- **Scan stats** — databases / tables / columns scanned + time elapsed

---

## 🎨 Keyword Color Map

| Color | Keywords Detected |
|---|---|
| 🔴 Red | `flag` `flg` `ctf` |
| 🟣 Magenta | `secret` `credential` `cred` |
| 🟡 Yellow | `token` `jwt` `bearer` |
| 🟠 Orange | `api` `apikey` `api_key` |
| 🔵 Cyan | `pass` `password` `passwd` |
| 💙 Blue | `admin` `root` `superuser` |
| 🟢 Green | `{...}` curly brace patterns |

---

## ⚙️ Requirements

- `bash` (version 4.0 or higher)
- `curl`
- `grep`
- `sed`
- `sort`

Check if you have everything:

```bash
bash --version
curl --version
```

All of these come pre-installed on Linux and macOS. No extra dependencies needed.

---

## 📥 Download

### Option 1 — wget

```bash
wget https://raw.githubusercontent.com/amanseczx/FlagFind/main/FlagFind.sh
```

### Option 2 — curl

```bash
curl -O https://raw.githubusercontent.com/amanseczx/FlagFind/main/FlagFind.sh
```

### Option 3 — git clone (full repo)

```bash
git clone https://github.com/amanseczx/FlagFind.git
cd FlagFind
```

---

## 🔧 Installation & Setup

Follow these steps exactly after downloading:

### Step 1 — Verify the file is there

```bash
ls -lh FlagFind.sh
```

You should see something like:

```
-rw-r--r-- 1 user user 14K May 23 12:00 FlagFind.sh
```

### Step 2 — Give execute permission

```bash
chmod +x FlagFind.sh
```

Verify permission was set:

```bash
ls -lh FlagFind.sh
```

Now it should show:

```
-rwxr-xr-x 1 user user 14K May 23 12:00 FlagFind.sh
```

The `x` means it is now executable.

### Step 3 — (Optional) Move to system path so you can run it from anywhere

```bash
sudo mv FlagFind.sh /usr/local/bin/FlagFind
```

Then run from anywhere:

```bash
FlagFind
```

---

## 🚀 Usage

### Interactive mode (recommended)

Just run the script and it will ask for the target URL:

```bash
./FlagFind.sh
```

You will see:

```
  Target URL  »  
```

Paste your ClickHouse URL and press Enter.

### Direct mode (pass URL as argument)

```bash
./FlagFind.sh http://target.com:8123
```

### With a URL that has a path (auto-strips /play and trailing slashes)

```bash
./FlagFind.sh http://target.com:9000/play
```

The tool automatically cleans the URL to just `http://target.com:9000`.

---

## 📖 Step-by-Step Example

```bash
# Step 1 — Download
wget https://raw.githubusercontent.com/amanseczx/FlagFind/main/FlagFind.sh

# Step 2 — Give permission
chmod +x FlagFind.sh

# Step 3 — Run it
./FlagFind.sh http://challenge.example.com:8123
```

**What happens next:**

```
[>>>] PHASE 1  ·  Database Enumeration
  ·  VERY_IMPORTANT
  ·  deepleak
  ·  default

[>>>] PHASE 2  ·  Tables in  deepleak
  ·  deepleak.log_stream
  ·  deepleak.metric_stream
  ·  deepleak.rrweb

▶ deepleak.log_stream
  [INF]   Schema  →  deepleak.log_stream
  [INF]   Data dump  →  deepleak.log_stream
  [INF]   Flag Hunt  — scanning deepleak.log_stream...
  [HIT]   deepleak.log_stream  →  system.flag Security audit log: {WIZFLAG-congrats_on_hacking}
  [HIT]   deepleak.log_stream.span_name  →  auth.token
```

---

## 📊 Final Summary Output

At the end of every scan, FlagFind prints a complete numbered list of every sensitive hit found:

```
  ╔══════════════════════════════════════════════════════════════╗
  ║          🏴  FLAG HUNT  —  FINAL SUMMARY  🏴                  ║
  ╚══════════════════════════════════════════════════════════════╝

  Databases scanned   3
  Tables    scanned   4
  Columns   scanned   25
  Time elapsed        63s

  ✔  Found 23 unique sensitive hit(s)

  ────────────────────────────────────────────────────────────
  [01]  system.flag Security audit log: {WIZFLAG-congrats_on_hacking_a_database}
  ────────────────────────────────────────────────────────────
  [02]  JWT Token generated: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  ────────────────────────────────────────────────────────────
  [03]  Database connection string: postgresql://admin:SecurePass123!@db.internal
  ────────────────────────────────────────────────────────────
  ...

  Saved to   /tmp/flagfind_results.txt
```

All results are also saved automatically to `/tmp/flagfind_results.txt`.

---

## 💾 Output File

Every hit is saved to `/tmp/flagfind_results.txt` in plain text (no ANSI colors), so you can:

```bash
# View all saved flags
cat /tmp/flagfind_results.txt

# Search for a specific keyword
grep -i "flag" /tmp/flagfind_results.txt

# Count total hits
wc -l /tmp/flagfind_results.txt

# Copy to your working directory
cp /tmp/flagfind_results.txt ./results.txt
```

---

## ⚠️ Disclaimer

This tool is intended for **authorized security testing and CTF competitions only**.

Do not use FlagFind against any system you do not have explicit permission to test. The author is not responsible for any misuse of this tool.

---

## 🏷️ Version History

| Version | Changes |
|---|---|
| **v1.0.4** | Dual-strategy flag hunt (full-row + per-column), smart dedup, error handling for 502/HTML/DB exceptions, clean numbered flag output, scan stats counter |
| v1.0.3 | Added parallel column scanning, improved final summary table |
| v1.0.2 | Fixed ANSI-safe table padding, keyword color map |
| v1.0.1 | Added spinner, phase headers, nuclei-style output |
| v1.0.0 | Initial release |

---

## 👤 Author

**amanseczx**

> *Built for CTF players who need speed, clarity, and complete coverage.*
