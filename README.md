# ZipInspector

A self-contained **Flask** web application for browsing, searching, previewing, and downloading individual files or folders from remote **ZIP** and **RAR (RAR4/RAR5)** archives over HTTP/HTTPS **without downloading the entire archive**.

**[Environment Variables](#environment-variables) · [Quick Start](#quick-start) · [Requirements](#requirements) · [Deployment Note](#deployment-note) · [Features](#features) · [License](#license)**

It uses **HTTP Range Requests (`206 Partial Content`)** to read only archive headers, directory indexes, and the specific byte ranges needed for each file.

---

## Features

### Remote Archive Browsing
- **ZIP**: Reads the Central Directory directly via `remotezip` with support for **Zstandard (method 93)** and optional **Deflate64**.
- **RAR4 & RAR5**:
  - **Quick Open fast path (RAR5)**: Parallel download of the Quick Open index, header verification against live archive bytes, and concurrent walking of uncached gaps.
  - **Sequential header hopping**: Adaptive `RangeReader` with small 4 KB peeks on big jumps, retry/backoff handling (`429`/`503` `Retry-After`), and live **SSE progress streaming** with **Stop & View Partial**.
  - **Unicode & modern metadata**: RAR4 `LHD_UNICODE` (UTF-16LE) filenames, RAR5 extra records (NTFS/Unix timestamps, BLAKE2sp hashes, symlink/redirection flags), RAR7/dictionary info, header CRC checks, and **SFX (`.exe`)** detection.

### Fast Preview & Streaming Downloads
- **Single files, folders, and batch selections**: Download individual files directly or package selected files/folders into an on-the-fly **`.zip`** with exact `Content-Length` (ZIP64 supported).
- **Live-pipe compressed RAR downloads**: Streams RAR4/RAR5 compressed entries straight through **`bsdtar` / `libarchive`** (`tar -xOf -`) with ordered parallel Range fetching so downloads start right away without waiting for a full temp file.
- **Fallback extractor + slice cache**: Automatically falls back to **`unrar` / `7zz` / `7z`** (validating RAR5 support) with in-flight deduplication and an LRU on-disk solid-block slice cache.
- **Parallel stored downloads**: Streams large stored (> 2 MB) ZIP and RAR files across 4 parallel 1 MB Range requests with CRC32 verification.
- **Media seeking**: `/api/raw` supports incoming HTTP `Range` (`206 Partial Content`) for stored ZIP/RAR audio and PDF streaming.

### Web Explorer UI
- Breadcrumb navigation, sorting, pagination, category chips (`Code`, `Images`, `Audio`, `Docs`, `Archives`, `>10MB`), and local/global wildcard search (`*.json`).
- **Inspector Modal**:
  - **Preview**: Images, audio, PDFs, RFC-4180 CSV tables, syntax-highlighted code (Prism.js with size guard), pretty-printed JSON, sanitized Markdown (Marked.js + DOMPurify), and `.url` shortcuts.
  - **Metadata**: Uncompressed/compressed sizes, ratio, method/dict info, CRC32 / BLAKE2sp, encryption, and modified date.
  - **Hex View**: Inspect the first 4 KB of file bytes.
- **Batch export**: Download selections as `.zip` or generate `cURL`, `PowerShell`, `Wget`, or direct download links (comma-safe `file=` params & `POST` support).

### Security Hardening
- Built-in **SSRF validator** blocking private, loopback, and link-local/metadata IPs on initial and redirected URLs (override locally with `ALLOW_PRIVATE_URLS=1`).
- TTL-bounded, thread-safe redirect cache for expiring pre-signed URLs.
- `X-Content-Type-Options: nosniff`, sandboxed CSP headers, and forced download disposition for active HTML/SVG/XML served through `/api/raw`.
- DOMPurify sanitization on rendered Markdown previews and safe attribute handling in the UI.

---

## Requirements

- **Python 3.9+**
- Python dependencies from `requirements.txt` (core: `flask`, `requests`, `remotezip`; optional: `zstandard`, `zipfile-deflate64`)
- **For compressed / solid RAR streaming & extraction:**
  - **Windows**: Automatically checks `bsdtar.exe` in the same folder as `fileex2.py` (as well as `PATH` and Windows 10/11’s built-in `C:\Windows\System32\tar.exe`). Optionally install `UnRAR` or `7-Zip` as fallback (especially for RAR7/huge dictionaries).
  - **Linux / macOS / Docker**: Install `libarchive-tools` (for `bsdtar`), and optionally `unrar` or `7zz`/`7z` with RAR5 support.

> **Note:** Target servers must support HTTP Range requests (`206 Partial Content`). Encrypted-header archives (`-hp`), password-protected entries, and split multi-volume entries cannot be downloaded from a single URL.

---

## Quick Start

```bash
git clone https://github.com/medoomem/ZipInspector.git
cd ZipInspector
pip install -r requirements.txt
python fileex2.py
```

Open `http://localhost:7860` in your browser and paste a direct `.zip` or `.rar` URL.

### Windows (LAN / local servers)

```cmd
set ALLOW_PRIVATE_URLS=1
python fileex2.py
```

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `7860` | Listening port for the Flask server. |
| `RAR_BSDTAR` | *auto-detect* | Path to `bsdtar` / `tar.exe` for live-pipe RAR streaming. |
| `RAR_DISABLE_BSDTAR` | `0` | Set to `1` to force disk-slice extraction via `unrar`/`7z`. |
| `RAR_EXTRACTOR` | *auto-detect* | Explicit path to `unrar`, `7zz`, or `7z`. |
| `RAR_DOWNLOAD_WORKERS` | `4` | Parallel HTTP Range workers for RAR streaming/slices (`1`–`8`). |
| `RAR_EXTRACT_MAX_BYTES` | `536870912` (512 MB) | Max slice span fetched for fallback/solid RAR extraction. |
| `RAR_EXTRACT_TIMEOUT` | `300` | Timeout in seconds for external extractors. |
| `RAR_SLICE_CACHE_MAX_BYTES` | `268435456` (256 MB) | Max on-disk LRU cache size for solid-block slices. |
| `RAR_TMP_DIR` | *OS temp dir* | Directory for temporary RAR slices (useful if `/tmp` is small `tmpfs`). |
| `ALLOW_PRIVATE_URLS` | `0` | Set to `1` to allow inspecting archives hosted on `localhost`/LAN IPs. |

---

## Deployment Note

Archive listings, preview caches, and active RAR scan states are stored in memory. Run with **one worker and multiple threads**:

```bash
gunicorn -w 1 --threads 16 -b 0.0.0.0:7860 fileex2:app
```

---

## License

MIT — see [LICENSE](LICENSE).
