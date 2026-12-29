# Country Proxy Scraper

A command-line tool that scrapes fresh free-proxy lists from three public providers, live-tests candidates concurrently, verifies each working proxy's **real exit country**, and returns exactly the number of working proxies you asked for — for a chosen country.

Built with **Python 3.11+ and zero external dependencies** (standard library only).

## Sources

The tool queries the official JSON APIs behind these public pages (faster and more reliable than scraping HTML tables):

| Source | Page | API endpoint used |
|---|---|---|
| ProxyScrape | <https://proxyscrape.com/free-proxy-list> | `api.proxyscrape.com/v4/free-proxy-list/get` |
| Geonode | <https://geonode.com/free-proxy-list> | `proxylist.geonode.com/api/proxy-list` |
| Proxmint | <https://proxmint.com/free-proxies> | `proxmint.com/api/free-proxies` |

If one source times out or is down, the tool logs it and continues with the others.

## Supported countries

Only the country codes below are enabled (the ones that returned verified working proxies in a live census of all three sources):

`US` `GB` `ID` `VN` `MX` `BD` `IN` `UA` `RU` `HK` `JP` `ZA` `BG`

Any other code — even a valid ISO 3166-1 code like `DE` or `FR` — is rejected with the allowed list.

## How it works

1. **Fetch** — pulls country-filtered candidate lists from all three providers in parallel (with pagination and retries).
2. **Deduplicate & prioritize** — merges duplicates across providers and orders candidates by cross-source agreement, provider freshness, and country tag.
3. **Scan in real time** — tests candidates concurrently (default 200 at a time) with HTTP `CONNECT`, SOCKS5, and SOCKS4 handshakes.
   - Default `https` mode tunnels TLS to the target with **strict certificate verification**, so returned proxies work in normal browsers, `curl`, and `requests`.
   - `http` mode tests plain HTTP requests (faster, higher yield).
4. **Verify exit country** — a proxy only counts if its **exit IP** geolocates to your requested country (not just the provider's country label). Geolocation uses `ip-api.com` batch lookup with an `ipwho.is` fallback and caching.
5. **Exact count with early stop** — stops the moment N verified working proxies are found. If it falls short before the scan time runs out, it refreshes all three lists, retries failed candidates, and pulls global lists as a supplement (still filtered by exit-country geolocation). It **never pads results with dead or wrong-country proxies**.

## Installation

No packages to install. Just clone and run:

```bash
git clone https://github.com/Akila-Widuruwan/proxy-scraper.git
cd proxy-scraper
python proxy_scraper.py
```

Requires Python 3.11 or newer.

## Usage

### Interactive mode

```bash
python proxy_scraper.py
```

It prompts for three inputs:

```
Country code [US, GB, ID, VN, MX, BD, IN, UA, RU, HK, JP, ZA, BG]: GB
How many working proxies do you want? 5
Scan time in seconds (total time budget, default 60): 45
```

- **Scan time** is the total search budget in seconds after the lists are fetched. Press Enter to keep the default of 60s. Valid range: 1–3600.

### Non-interactive / scripted mode

```bash
python proxy_scraper.py --country US --count 10
python proxy_scraper.py -c GB -n 5 --mode http --max-wait 90
python proxy_scraper.py -c JP -n 5 --format table --output jp.txt
```

When both `-c` and `-n` are given, no prompts appear (scan time defaults to 60s unless `--max-wait` is set).

### Options

| Option | Default | Description |
|---|---|---|
| `-c`, `--country` | prompted | Enabled ISO 3166-1 alpha-2 country code |
| `-n`, `--count` | prompted | Number of working proxies wanted (1–10000) |
| `--max-wait` | 60 (or prompted) | Total scan time budget in seconds (1–3600) |
| `--timeout` | 12.0 | Per-proxy timeout in seconds across all test targets |
| `--mode` | `https` | `https` = tunnel HTTPS with strict TLS; `http` = plain HTTP check |
| `--schemes` | `http,socks4,socks5` | Proxy transports to accept |
| `--sources` | `proxyscrape,geonode,proxmint` | Providers to query |
| `--concurrency` | 200 | Maximum simultaneous proxy checks |
| `--verify-tls` / `--insecure-tls` | `--verify-tls` | Strict TLS certificate validation (default) or allow self-signed/MITM certs for a higher pass rate |
| `--trust-source-country` | off | Trust provider country tags instead of verifying the exit IP's country |
| `--no-supplement` | off | Only use country-filtered provider lists (no global-list supplement) |
| `--max-pages` | 8 | Maximum pages fetched per provider per refresh |
| `--format` | `uri` | Stdout format: `uri`, `table`, or `json` |
| `-o`, `--output` | `proxies_<CC>_<N>.txt` | Output `.txt` path (a matching `.json` is written alongside) |
| `--no-save` | off | Do not write output files |

### Output

- **Stdout**: clean results only — one `scheme://ip:port` per line by default (`--format table` or `--format json` for more detail). Progress logs go to stderr.
- **Files** (unless `--no-save`): `proxies_<CC>_<N>.txt` with one proxy URI per line, plus `proxies_<CC>_<N>.json` with latency, exit IP, country verification flag, anonymity, sources, and check timestamp.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Exact requested count of verified working proxies returned |
| `2` | Partial results — scan time ran out before reaching the count |
| `1` | No working proxies found |
| `130` | Interrupted by user |

## Example output

```
$ python proxy_scraper.py -c GB -n 3 --mode http
Scanning GB for 3 working proxies (scan time 60s, mode=http).
Fetching GB candidates from: proxyscrape, geonode, proxmint ...
  Source proxyscrape: 1 entries collected (1 page(s))
  Source geonode: 50 entries collected (1 page(s))
  Source proxmint: 10 entries collected (1 page(s))
Unique protocol candidates for GB: 59
Round 1: checking 59 candidate(s) (already verified 0/3, elapsed 0.0s)...
  [OK 1/3] socks5://134.209.29.120:1080  (1500 ms)
...
Summary: 3/3 working GB proxies verified in 28.4s (mode=http, checked=149, transport_ok=83, country_mismatch=80).
```

## Tests

Offline unit tests use local mock HTTP / SOCKS5 / SOCKS4 servers — no internet needed:

```bash
python -m unittest -v test_proxy_scraper.py
```

They cover protocol handshakes, chunked HTTP parsing, wrong-country rejection, exact-count orchestration, geo lookup caching, the country whitelist, and the interactive scan-time prompt.

## Notes and limitations

- **Free proxies churn fast.** A proxy verified a minute ago can drop at any time. The tool guarantees the proxies were working and in the right country at check time, not later.
- **Provider labels can be wrong.** That's why exit-country verification exists; expect some candidates to be discarded as `country_mismatch`.
- **Rare countries can be slow.** Free pools may temporarily hold fewer than N genuinely working proxies for a country. Raise `--max-wait`, try `--mode http`, or lower `--count`.
- **HTTPS vs HTTP.** Providers label HTTPS-`CONNECT`-capable HTTP proxies as `https`; the tool normalizes them to `http://ip:port`, which is the correct format for `requests`, `curl`, and browsers.
- **TLS interception.** Many free proxies intercept TLS with self-signed certificates. Strict verification is the default so returned proxies work with standard clients; use `--insecure-tls` only if you accept certificate warnings.

## Disclaimer

This tool collects and tests proxies that are already publicly listed by third-party providers. Free proxy lists are inherently untrusted — do not send credentials, payment data, or other sensitive information through them. Use the tool only for lawful purposes and in compliance with the terms of service of the sites you access and the laws that apply to you.
