#!/usr/bin/env python3
"""
incognito_timeline.py - recover incognito browsing residue from live process memory.

Sources:
  Chrome    URLs from the main browser process memory (live mode only)
  Explorer  window titles ("<page title> - Google Chrome")
  Discord   window titles it captured

Modes:
  live       The incognito window has been closed, Chrome is still running.
             Scans Chrome + Explorer + Discord.
  post-exit  Chrome has fully exited, so its memory no longer exists. Scans
             Explorer + Discord (and, with --all, every other process).
             Expect page titles at best; URLs do not survive a full exit.

Noise removal (Chrome holds many URLs it never navigated to):
  1. Baseline: a fresh Chrome with an empty profile is started once, its URLs
     are recorded (built-in search engines, Google domains, font and
     certificate URLs, help links) and subtracted. Cached per Chrome version in
     baseline-<version>.txt next to this script. Off by default; --baseline to use.
  2. Structural filters: search templates (%s), wildcard patterns, storage
     partition keys (_default), cache keys (two URLs glued together),
     truncated hosts, resources, ad/analytics/telemetry endpoints.
  3. Profile on disk: incognito writes nothing to the profile folder, so any
     URL, search or title found in History or in any other profile file
     (saved tabs, cache, cookies, shortcuts...) is normal browsing and is
     hidden (--show-history to see it). Tracking parameters are ignored.
  4. Address-bar typing prefetches (searches for each partial word) are
     hidden (--show-suggestions).

Labels:
  incognito mode  in memory but nowhere in the profile on disk. An inference:
                  a normal visit from the last few seconds may not be saved
                  yet, and background requests can still land here.
  non incognito   found in the profile on disk (only shown with --show-history).

What this tool cannot recover (tested against known visits):
  - Visit times. For incognito rows the timestamp is when this tool RECOVERED
    the row, not when the page was visited.
  - Which title belongs to which URL; they are separate rows.
  - Visit order.

Usage:
  python incognito_timeline.py --mode live
  python incognito_timeline.py --mode post-exit
  python incognito_timeline.py --mode live --filter example.com --csv out.csv
"""
import argparse
import bisect
import collections
import csv
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

if os.name != "nt":
    sys.exit("Windows only.")

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- Win32 plumbing
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
READABLE = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.GetCurrentProcess.restype = wt.HANDLE
k32.SetPriorityClass.argtypes = [wt.HANDLE, wt.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

CHUNK = 4 * 1024 * 1024
_buf = ctypes.create_string_buffer(CHUNK)


def regions(pid):
    """Yield bytes of each readable private chunk of a process. Returns None if access is denied."""
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return None

    def gen():
        mbi, nread, addr = MBI(), ctypes.c_size_t(0), 0
        try:
            while addr < 0x7FFFFFFF0000:
                if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                    break
                base, size = mbi.BaseAddress or 0, mbi.RegionSize
                if size == 0:
                    break
                if (mbi.State == MEM_COMMIT and mbi.Type != MEM_IMAGE and (mbi.Protect & READABLE)
                        and not (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))):
                    off = 0
                    while off < size:
                        n = min(CHUNK, size - off)
                        if k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), _buf, n,
                                                 ctypes.byref(nread)) and nread.value:
                            yield ctypes.string_at(_buf, nread.value)
                        off += n
                addr = base + size
        finally:
            k32.CloseHandle(h)
    return gen()


# ---------------------------------------------------------------- patterns and filters
BROWSER_SUFFIXES = ["Google Chrome", "Brave", "Microsoft Edge", "Chromium"]
URL_CHARS = rb"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]"
URL_A = re.compile(rb"https?://" + URL_CHARS + rb"{4,2048}")
URL_W = re.compile(b"h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00(?:" + URL_CHARS + b"\x00){4,2048}")
TITLE_SUFFIX = {"chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge", "brave.exe": "Brave"}
TITLE_NEEDLES_A = [(" - " + s).encode("ascii") for s in BROWSER_SUFFIXES]
TITLE_NEEDLES_W = [(" - " + s).encode("utf-16-le") for s in BROWSER_SUFFIXES]


def set_title_browser(browser):
    """Only collect window titles of the browser being examined."""
    global TITLE_NEEDLES_A, TITLE_NEEDLES_W
    s = TITLE_SUFFIX.get(browser)
    if s:
        TITLE_NEEDLES_A = [(" - " + s).encode("ascii")]
        TITLE_NEEDLES_W = [(" - " + s).encode("utf-16-le")]
URL_START_A = b"http"
URL_START_W = b"h\x00t\x00t\x00p\x00"

INCOGNITO = "incognito mode"
NORMAL = "non incognito"

NOISE = ("chrome://", "chrome-extension://", "chrome-search://", "devtools://",
         "ogads-pa.", "/about/products?tab=",  # Google bar / apps-launcher background requests
         # links built into Chrome's Settings pages (privacy, payments, Gemini, clear data)
         "utm_source=chrome", "myactivity.google.com/", "chrome.google.com/data", "wallet.google.com/",
         "policies.google.com/", "gemini.google.com/apps", "support.google.com/a/answer/15706919",
         "ga-chrome-actions", "source=chrome.crn",
         # copyright, vendor and licence URLs embedded in font files Chrome has loaded
         "typography", "monotype.com", "agfamonotype", "scripts.sil.org", "unicode.org/copyright",
         "wiki/mit_license", "fontbureau.com", "itcfonts.com", "founder.com.cn", "fonts.google.com",
         "/blob/main/license", "/blob/master/license", "adobe.com/type", "linotype.com",
         "fontfabric", "ascenderfonts", "bitstream.com", "urwpp.de",
         "update.googleapis.com", "clients1.google", "clients2.google", "clients3.google",
         "clients4.google", "clientservices.googleapis", "safebrowsing", "gstatic.com",
         "www.w3.org", "schemas.microsoft.com", "schemas.openxmlformats", "://localhost",
         "://127.0.0.1", "purl.org", "ns.adobe.com", "schema.org", "googleapis.com/",
         "gvt1.com", "chromium.org", "goo.gl/", "crbug.com", "content-autofill",
         "optimizationguide", "accounts.google.com/", "csp.withgoogle.com", "ogs.google.com",
         "play.google.com/log", "doubleclick.net", "google-analytics.com", "googletagmanager",
         "googlesyndication", "adtrafficquality", "sentry.io", "datadoghq", "cloudflareinsights",
         "/gen_204", "/log_event", "/error/", "browser_reporting", "cspreport", "/beacon",
         "support.google.com/chrome", "chromeenterprise.google", "chromestatus.com",
         "google.com/chrome/", "unisolated.invalid", "dns-tunnel-check", "privacy-gateway",
         "pki.goog", "digicert.com", "verisign.com", "/pkiops/", "/pki/", "crl.", "ocsp.",
         "aka.ms/", "go.microsoft.com/fwlink", "usp=chrome_", "chrome_newtab", "/installwebapp",
         # browser self-updates
         "dl.google.com", "google.com/dl/", "delivery.mp.microsoft.com", "edgedl.me.gvt1",
         "www.bing.com/chrome/", "ecosia.org/newtab")
RESOURCE = re.compile(r"\.(?:ico|png|jpe?g|gif|svg|webp|avif|css|js|mjs|woff2?|ttf|otf|map|json|wasm|"
                      r"webmanifest|crt|crl)\w?$", re.I)
TLD = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$")
UI_TITLES = re.compile(r"window (?:split|focus) layout|^@?New (?:Incognito )?tab$|^Group \||^Untitled$|"
                       r"^about:blank$|"
                       # Windows Snap layout labels: "<App>, Bottom right quarter, 50% width ..."
                       r", (?:(?:top|bottom|left|right) ?)+(?:half|quarter|third|two-thirds)\b|\d+% width",
                       re.I)
# Chrome's own pages. A title that is the tail of one of these ("s new") is a fragment of it.
CHROME_PAGES = ["What's new", "New tab", "New Incognito tab", "Untitled", "Settings", "Downloads",
                "History", "Extensions", "Bookmarks", "Password Manager", "Welcome to Chrome",
                "Chrome Web Store", "Google Chrome", "Sign in - Google Accounts", "Privacy Guide",
                "Privacy and security", "Delete browsing data", "Clear browsing data",
                "Third-party cookies", "Site settings", "Security", "Autofill and passwords",
                "Payment methods", "Search engine", "Appearance", "On startup", "Performance",
                "System", "Reset settings", "About Chrome", "Profiles", "AI innovations"]
VOLATILE = {"rlz", "sca_esv", "sca_upv", "ei", "ved", "uact", "oq", "gs_lp", "gs_lcrp", "gs_ssp",
            "sclient", "sourceid", "ie", "sxsrf", "aqs", "client", "bih", "biw", "dpr", "themerefresh",
            "feature", "si", "pp", "sa", "usg", "fbclid", "gclid", "iflsig", "hl", "authuser", "sei",
            "mstk", "csui", "nem", "atvm", "aep", "udm", "source", "ref", "ref_src", "fbs", "_ga"}


def clean_url(raw, keep_resources=False):
    u = raw.rstrip(".,;:'\")]}>")
    # Cache keys glue the site in front of the URL ("https://a.com/https://www.a.com/page"):
    # keep the inner URL.
    inner = re.search(r"/(https?://.+)$", u[8:])
    if inner:
        u = inner.group(1)
    low = u.lower()
    if len(u) < 12 or any(n in low for n in NOISE):
        return None
    if re.match(r"https://support\.google\.com/[\w-]+\?p=", low):
        return None   # Chrome's built-in help links ("Learn more") use ?p=<topic>
    if re.match(r"https://www\.google\.[a-z.]+/search\?", low) and not re.search(r"[?&]q=[^&]", low):
        return None   # a search URL with no search term: a template, not a search
    if re.search(r"[a-z0-9]https?://", low[8:]):
        return None   # two strings glued together in memory ("...asmrhttps://...")
    if "%s" in u or "*" in u or low.endswith("_default") or "_default" in low.rsplit("/", 1)[-1]:
        return None   # search templates, wildcard patterns, storage partition keys
    rest = u.split("://", 1)[1]
    host_port = re.split(r"[/?#]", rest, maxsplit=1)[0]
    host, _, port = host_port.split("@")[-1].partition(":")
    if port and not port.isdigit():
        return None
    labels = host.split(".")
    if len(labels) < 2 or host != host.lower() or "" in labels or not TLD.match(labels[-1]):
        return None
    path = rest[len(host_port):]
    if not path:
        u += "/"
        path = "/"
    if 1 < len(path) <= 2:
        return None   # "/J", "/0": a URL with a stray byte after it
    if not keep_resources and RESOURCE.search(re.split(r"[?#]", path, maxsplit=1)[0]):
        return None
    return u


def clean_title(raw):
    t = re.sub(r" and \d+ more pages?$", "", raw.strip())
    t = re.sub(r"^@(?=\S)", "", t)   # Chrome stores some titles after a stray '@' byte
    if len(t) < 2 or not re.search(r"[A-Za-z0-9]", t) or UI_TITLES.search(t):
        return None
    low = t.lower()
    if any(p.lower().endswith(low) for p in CHROME_PAGES):
        return None
    return t


def norm(u):
    """Normalise a URL for comparing against History: drop fragment, tracking params, trailing /."""
    try:
        s = urlsplit(u)
    except ValueError:
        return u
    q = sorted((k, v) for k, v in parse_qsl(s.query, keep_blank_values=True)
               if k.lower() not in VOLATILE and not k.lower().startswith("utm_"))
    out = "%s://%s%s" % (s.scheme, s.netloc.lower().removeprefix("www."), s.path.rstrip("/"))
    return out + ("?" + urlencode(q) if q else "")


# ---------------------------------------------------------------- scanning
def _titles_in(data, out):
    """Find '<title> - <Browser>' by locating the suffix and walking back."""
    n = len(data)
    for needle in TITLE_NEEDLES_A:
        i = data.find(needle)
        while i != -1:
            end = i + len(needle)
            if end >= n or not (32 <= data[end] < 127):
                j = i
                while j > 0 and i - j < 300 and 32 <= data[j - 1] < 127:
                    j -= 1
                t = clean_title(data[j:i].decode("ascii", "replace"))
                if t:
                    out.add(t)
            i = data.find(needle, end)
    for needle in TITLE_NEEDLES_W:
        i = data.find(needle)
        while i != -1:
            end = i + len(needle)
            if i % 2 == 0:
                j = i
                while j >= 2 and (i - j) < 600 and data[j - 1] == 0 and 32 <= data[j - 2] < 127:
                    j -= 2
                t = clean_title(data[j:i].decode("utf-16-le", "replace"))
                if t:
                    out.add(t)
            i = data.find(needle, end)


def _urls_in(data, out, keep_resources):
    """Locate 'http' with a plain search, then match the URL only at that spot."""
    for start, rx, wide in ((URL_START_A, URL_A, False), (URL_START_W, URL_W, True)):
        i = data.find(start)
        while i != -1:
            m = rx.match(data, i)
            if m:
                v = m.group()
                u = clean_url((v.replace(b"\x00", b"") if wide else v).decode("ascii", "replace"),
                              keep_resources)
                if u:
                    out[u] += 1
                i = data.find(start, m.end())
            else:
                i = data.find(start, i + 1)


def scan(pid, want_urls, keep_resources):
    """Return (titles: set, urls: Counter, MB read) for one process, or None if access is denied."""
    it = regions(pid)
    if it is None:
        return None
    titles, urls, read = set(), collections.Counter(), 0
    for data in it:
        read += len(data)
        _titles_in(data, titles)
        if want_urls:
            _urls_in(data, urls, keep_resources)
    return titles, urls, read / 1048576


def list_processes():
    ps = ("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine,ExecutablePath | "
          "ConvertTo-Json -Compress")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                         capture_output=True, text=True).stdout.strip()
    rows = json.loads(out) if out else []
    return [rows] if isinstance(rows, dict) else rows


# ---------------------------------------------------------------- baseline
def find_browser_exe(browser, running):
    for p in running:
        if p.get("ExecutablePath"):
            return p["ExecutablePath"]
    sub = {"chrome.exe": r"Google\Chrome\Application\chrome.exe",
           "msedge.exe": r"Microsoft\Edge\Application\msedge.exe",
           "brave.exe": r"BraveSoftware\Brave-Browser\Application\brave.exe"}.get(browser)
    for root in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                 os.environ.get("LOCALAPPDATA")):
        if root and sub and Path(root, sub).exists():
            return str(Path(root, sub))
    return None


def file_version(path):
    out = subprocess.run(["powershell", "-NoProfile", "-Command",
                          "(Get-Item -LiteralPath '%s').VersionInfo.ProductVersion" % path],
                         capture_output=True, text=True).stdout.strip()
    return out or "unknown"


def build_baseline(exe, browser, keep_resources):
    """Start the browser with an empty throwaway profile, record the URLs it holds, then close it."""
    profile = Path(tempfile.mkdtemp(prefix="incog-baseline-"))
    urls = collections.Counter()
    # --do-not-de-elevate: from an admin prompt Chrome otherwise relaunches itself as a normal
    # process and the tool loses track of it.
    proc = subprocess.Popen([exe, "--user-data-dir=%s" % profile, "--no-first-run",
                             "--no-default-browser-check", "--disable-sync", "--do-not-de-elevate",
                             "--window-position=-32000,-32000", "about:blank"])
    try:
        main_pid = None
        for _ in range(60):
            time.sleep(0.5)
            for p in list_processes():
                cl = p.get("CommandLine") or ""
                if (p["Name"].lower() == browser and str(profile).lower() in cl.lower()
                        and "--type=" not in cl):
                    main_pid = p["ProcessId"]
            if main_pid:
                break
        if not main_pid:
            log("warning: could not start a clean %s for the baseline" % browser)
            return None
        # Let it load its built-in data and what Windows feeds it (shell / recent-files / Office
        # integration adds URLs well after start-up).
        for left in range(45, 0, -15):
            log("  baseline: waiting %ds for the clean browser to settle..." % left)
            time.sleep(15)
        r = scan(main_pid, True, keep_resources)
        if r:
            urls = r[1]
        subprocess.run(["taskkill", "/PID", str(main_pid), "/T", "/F"], capture_output=True)
    finally:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(1)
        shutil.rmtree(profile, ignore_errors=True)
    return set(urls)


def load_baseline(exe, browser, rebuild, keep_resources, max_age_min):
    """The baseline holds this machine's Windows-fed URLs too, which change as the user works,
    so a cached one is reused only while it is fresh."""
    ver = file_version(exe)
    prefix = "baseline-%s-" % browser.split(".")[0]
    path = HERE / ("%s%s.txt" % (prefix, ver))

    def read(p):
        return set(p.read_text(encoding="utf-8").split("\n")) - {""}

    if path.exists() and not rebuild:
        age = (time.time() - path.stat().st_mtime) / 60
        if age <= max_age_min:
            base = read(path)
            log("Baseline: %d URLs from %s (%.0f min old)" % (len(base), path.name, age))
            return base
        log("Baseline is %.0f min old; rebuilding." % age)
    log("Building baseline: starting a clean %s %s with an empty, throwaway profile (~50s)..." % (
        browser, ver))
    base = build_baseline(exe, browser, keep_resources)
    if base is None:
        # Fall back to the newest cached baseline (any version): far better than none.
        old = sorted(HERE.glob(prefix + "*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
        if old:
            log("Using the previous baseline instead: %s" % old[0].name)
            return read(old[0])
        log("No baseline available; expect more noise.")
        return set()
    path.write_text("\n".join(sorted(base)), encoding="utf-8")
    log("Baseline: %d URLs saved to %s" % (len(base), path.name))
    return base


def strip_baseline(urls, baseline):
    """Remove baseline URLs, also when the memory copy is the baseline URL plus extra bytes."""
    if not baseline:
        return urls
    base_norm = {norm(b) for b in baseline}
    out = collections.Counter()
    for u, c in urls.items():
        if u in baseline or norm(u) in base_norm:
            continue
        out[u] = c
    return out


# ---------------------------------------------------------------- History
def user_data_dirs(browser_procs, browser):
    dirs = set()
    for p in browser_procs:
        m = re.search(r'--user-data-dir="?([^"]+?)"?(?:\s--|$)', p.get("CommandLine") or "")
        if m:
            dirs.add(m.group(1).strip())
    if not dirs:
        local = os.environ.get("LOCALAPPDATA", "")
        default = {"chrome.exe": r"Google\Chrome\User Data", "brave.exe": r"BraveSoftware\Brave-Browser\User Data",
                   "msedge.exe": r"Microsoft\Edge\User Data"}.get(browser)
        if default:
            dirs.add(os.path.join(local, default))
    return [Path(d) for d in dirs]


def load_history(data_dirs):
    """Return (urls: {normalised url: last_visit datetime}, titles: set, files_read: list)."""
    urls, titles, read = {}, set(), []
    for d in data_dirs:
        for hist in list(d.glob("*/History")):
            tmp = Path(tempfile.mkdtemp(prefix="hist-"))
            try:
                try:
                    shutil.copy2(hist, tmp / "History")
                    src = "file:%s?mode=ro" % (tmp / "History").as_posix()
                except OSError:
                    src = "file:%s?mode=ro&immutable=1" % hist.as_posix()
                con = sqlite3.connect(src, uri=True)
                try:
                    for url, title, lv in con.execute("SELECT url, title, last_visit_time FROM urls"):
                        when = (datetime.fromtimestamp(lv / 1e6 - 11644473600, tz=timezone.utc)
                                if lv else None)
                        urls[norm(url)] = when
                        if title:
                            titles.add(title.strip())
                finally:
                    con.close()
                read.append(str(hist))
            except sqlite3.Error as e:
                log("warning: could not read %s (%s)" % (hist, e))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    return urls, titles, read


def url_in_history(u, hist_urls, hist_sorted):
    """Exact match after normalising, or the memory copy is a truncated History URL."""
    n = norm(u)
    if n in hist_urls:
        return True, hist_urls[n]
    i = bisect.bisect_left(hist_sorted, n)
    if i < len(hist_sorted) and hist_sorted[i].startswith(n) and len(urlsplit(n).path) > 1:
        return True, hist_urls[hist_sorted[i]]
    return False, None


def title_in_history(t, hist_titles):
    """Memory titles can be fragments or carry a stray byte, so match by containment."""
    if t in hist_titles:
        return True
    core = re.sub(r"^[^A-Za-z0-9]+", "", t)
    if len(core) < 8:
        return False
    return any(core in h or (len(h) >= 8 and h in core) for h in hist_titles)


# ---------------------------------------------------------------- whole-profile disk check
# Incognito writes nothing to the profile folder. Normal browsing is spread across it: saved
# tabs (Sessions), the disk cache, cookies, shortcuts, predictor data, and History. History alone
# is a weak reference (it can be nearly empty), so every file in the profile is checked.
def search_query(u):
    """The q= of a Google search URL, lowercased with spaces normalised, else None."""
    s = urlsplit(u)
    if "google." not in s.netloc or s.path != "/search":
        return None
    for k, v in parse_qsl(s.query):
        if k == "q":
            return " ".join(v.lower().split()) or None
    return None


def is_suggestion(u):
    """A search Chrome fetched while you typed in the address bar, not one you ran.
    Searches you run carry oq= (or result-page parameters); typing prefetches carry neither."""
    if search_query(u) is None:
        return False
    keys = {k.lower() for k, _ in parse_qsl(urlsplit(u).query, keep_blank_values=True)}
    return not keys & {"oq", "ved", "ei", "sca_esv", "sxsrf", "gs_lp", "fbs", "udm", "tbm", "start"}


def disk_index(data_dirs, titles):
    """Carve every file in each profile folder. Returns (normalised URLs, sorted list, search
    queries, titles that appear on disk, files read, MB read)."""
    pdirs = sorted({h.parent for d in data_dirs for h in d.glob("*/History")})
    needles = {}
    for t in titles:
        core = re.sub(r"^[^A-Za-z0-9]+", "", t)[:60]
        if len(core) >= 6:
            needles[t] = (core.encode("utf-8"), core.encode("utf-16-le"))
    urls = collections.Counter()
    on_disk_titles, files, size = set(), 0, 0
    for pd in pdirs:
        for dp, _, fns in os.walk(pd):
            for f in fns:
                p = os.path.join(dp, f)
                try:
                    if os.path.getsize(p) > 200 * 1024 * 1024:
                        continue
                    with open(p, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                files += 1
                size += len(data)
                _urls_in(data, urls, True)
                for t, (a, w) in needles.items():
                    if t not in on_disk_titles and (a in data or w in data):
                        on_disk_titles.add(t)
    nurls = {norm(u) for u in urls}
    queries = {q for q in map(search_query, urls) if q}
    return nurls, sorted(nurls), queries, on_disk_titles, files, size / 1048576


def url_on_disk(u, nurls, nsorted, queries):
    n = norm(u)
    if n in nurls:
        return True
    i = bisect.bisect_left(nsorted, n)
    if i < len(nsorted) and nsorted[i].startswith(n) and len(urlsplit(n).path) > 1:
        return True  # the memory copy is a truncated version of a URL on disk
    q = search_query(u)
    if q:
        if q in queries:
            return True
        # a known search with junk glued on ("<query>abc"), not a new search ("<query> abc")
        return any(len(k) >= 6 and q.startswith(k) and q[len(k)].isalnum() for k in queries
                   if len(q) > len(k))
    return False


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Recover incognito browsing residue from process memory.")
    ap.add_argument("--mode", choices=["live", "post-exit"], required=True)
    ap.add_argument("--browser", default="chrome.exe", help="browser process name (default chrome.exe)")
    ap.add_argument("--all", action="store_true", help="also scan every other accessible process for titles")
    ap.add_argument("--all-chrome-processes", action="store_true",
                    help="take URLs from every Chrome process, not just the main browser process")
    ap.add_argument("--show-history", action="store_true", help="also show non-incognito rows")
    ap.add_argument("--min-copies", type=int, default=3,
                    help="hide URLs found fewer times than this in memory (default 3; open pages "
                         "leave more copies than background noise)")
    ap.add_argument("--show-suggestions", action="store_true",
                    help="show searches Chrome prefetched while typing in the address bar")
    ap.add_argument("--no-disk-check", action="store_true",
                    help="only compare against History, not every file in the profile")
    ap.add_argument("--show-site-records", action="store_true",
                    help="show bare-site URLs (https://site.com/), which are usually cookie records")
    ap.add_argument("--baseline", action="store_true",
                    help="also subtract a clean-Chrome baseline (starts a hidden Chrome once, ~50s; "
                         "off by default, the built-in filters cover the same noise)")
    ap.add_argument("--no-baseline", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--rebuild-baseline", action="store_true", help="rebuild the cached baseline")
    ap.add_argument("--baseline-max-age", type=float, default=1440,
                    help="minutes a cached baseline stays valid (default 1440 = 1 day)")
    ap.add_argument("--user-data-dir", default=None, help="browser profile root to check History against")
    ap.add_argument("--filter", default=None, help="only show rows whose URL or title contains this text")
    ap.add_argument("--include-resources", action="store_true",
                    help="keep URLs of images, scripts, stylesheets, fonts and favicons")
    ap.add_argument("--csv", default=str(HERE / "chromehist.csv"),
                    help="where to write the full results (default: chromehist.csv next to this "
                         "script, overwritten each run)")
    ap.add_argument("--full", action="store_true",
                    help="print full URLs and titles in the terminal instead of a one-line preview")
    args = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True, errors="replace")
    sys.stderr.reconfigure(line_buffering=True, errors="replace")
    k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00004000)  # BELOW_NORMAL_PRIORITY_CLASS

    browser = args.browser.lower()
    set_title_browser(browser)
    watchers = {"explorer.exe", "discord.exe"}
    procs = [p for p in list_processes() if p["ProcessId"] > 4 and p["ProcessId"] != os.getpid()]
    all_browser = [p for p in procs if p["Name"].lower() == browser]
    main_browser = [p for p in all_browser if "--type=" not in (p.get("CommandLine") or "")]

    if args.mode == "live":
        if not all_browser:
            log("warning: no %s is running, so no URLs can be recovered. "
                "Did you mean --mode post-exit?" % browser)
        url_procs = all_browser if args.all_chrome_processes else main_browser
    else:
        if all_browser:
            log("warning: %s is still running (%d processes); it is skipped in post-exit mode. "
                "Close it fully first for a true post-exit result." % (browser, len(all_browser)))
        url_procs = []
    title_procs = [p for p in procs if p["Name"].lower() in watchers
                   or (args.all and p["Name"].lower() != browser)]

    data_dirs = [Path(args.user_data_dir)] if args.user_data_dir else user_data_dirs(main_browser, browser)
    hist_urls, hist_titles, hist_files = load_history(data_dirs)
    hist_sorted = sorted(hist_urls)
    if hist_files:
        log("History checked: %d profile(s), %d URLs" % (len(hist_files), len(hist_urls)))
    else:
        log("warning: no History database found under %s; cannot separate incognito from normal "
            "browsing." % ", ".join(map(str, data_dirs)))

    baseline = set()
    if url_procs and args.baseline and not args.no_baseline:
        exe = find_browser_exe(browser, main_browser)
        if exe:
            baseline = load_baseline(exe, browser, args.rebuild_baseline, args.include_resources,
                                     args.baseline_max_age)

    log("Mode: %s | URL sources: %d %s process(es) | title sources: %s" % (
        args.mode, len(url_procs), browser,
        ", ".join(sorted({p["Name"] for p in title_procs})) or "none"))

    t0 = time.time()
    title_src = collections.defaultdict(set)
    title_first = {}
    url_hits = collections.Counter()
    url_src = collections.defaultdict(set)
    url_first = {}
    denied = 0
    todo = title_procs + url_procs
    for n, p in enumerate(todo, 1):
        ps = time.time()
        r = scan(p["ProcessId"], p in url_procs, args.include_resources)
        now = datetime.now(timezone.utc)
        if r is None:
            denied += 1
            log("  [%d/%d] %s (pid %d): access denied" % (n, len(todo), p["Name"], p["ProcessId"]))
            continue
        titles, urls, mb = r
        log("  [%d/%d] %s (pid %d): %.0f MB in %.1fs" % (n, len(todo), p["Name"], p["ProcessId"],
                                                       mb, time.time() - ps))
        label = {"explorer.exe": "Explorer", "discord.exe": "Discord"}.get(
            p["Name"].lower(), p["Name"].rsplit(".", 1)[0].capitalize())
        for t in titles:
            title_src[t].add(label)
            title_first.setdefault(t, now)
        for u, c in urls.items():
            url_hits[u] += c
            url_src[u].add(label)
            url_first.setdefault(u, now)

    before = len(url_hits)
    url_hits = strip_baseline(url_hits, baseline)

    # Collapse duplicates: bare origins when a deeper URL on the same site was found, truncated
    # copies of a longer URL, and hosts that are a truncated prefix of another found host.
    found = sorted(url_hits)
    hosts = {urlsplit(u).netloc for u in found}
    deep = {re.match(r"https?://[^/]+/", u).group() for u in found if re.match(r"https?://[^/]+/.", u)}
    for u in found:
        host = urlsplit(u).netloc
        if re.fullmatch(r"https?://[^/]+/", u):
            if u in deep or any(h != host and h.startswith(host) for h in hosts):
                url_hits.pop(u, None)
                continue
        for v in found:
            if (v != u and u.startswith(v) and v[-1] not in "/?&#="
                    and u[len(v)] not in "/?&#="):
                url_hits.pop(u, None)
                break
    log("URLs: %d carved, %d after baseline and filters" % (before, len(url_hits)))

    # A bare site ("https://site.com/") with no page path is almost always a cookie, permission or
    # storage record that Chrome keeps loaded for every site it holds data for, not a visit.
    if not args.show_site_records:
        bare = [u for u in url_hits if re.fullmatch(r"https?://[^/?#]+/", u)]
        for u in bare:
            del url_hits[u]
        if bare:
            log("%d bare-site records hidden (cookie/permission entries; --show-site-records to show)"
                % len(bare))

    # Pages that were actually open leave several copies (7-9 in testing); background and
    # Windows-fed URLs almost always leave 1-2.
    few = [u for u, c in url_hits.items() if c < args.min_copies]
    for u in few:
        del url_hits[u]
    if few:
        log("%d URLs hidden with fewer than %d copies in memory (--min-copies 1 to show them)" % (
            len(few), args.min_copies))

    # One row per page: URLs that differ only in tracking parameters or #fragment are merged,
    # keeping the copy that looks like a search you ran over a typing prefetch.
    groups = collections.defaultdict(list)
    for u in url_hits:
        groups[norm(u)].append(u)
    for members in groups.values():
        if len(members) > 1:
            keep = max(members, key=lambda u: (not is_suggestion(u), url_hits[u], len(u)))
            url_hits[keep] = max(url_hits[u] for u in members)
            for u in members:
                if u != keep:
                    del url_hits[u]

    if not args.show_suggestions:
        sugg = [u for u in url_hits if is_suggestion(u)]
        for u in sugg:
            del url_hits[u]
        if sugg:
            log("%d address-bar typing suggestions hidden (--show-suggestions to show)" % len(sugg))

    for t in sorted(title_src, key=len):
        if any(t != o and t in o for o in title_src):
            for o in title_src:
                if t != o and t in o:
                    title_src[o] |= title_src[t]
                    title_first[o] = min(title_first[o], title_first[t])
            del title_src[t]

    ds = time.time()
    if data_dirs and not args.no_disk_check:
        d_urls, d_sorted, d_queries, d_titles, d_files, d_mb = disk_index(data_dirs, list(title_src))
        log("Profile on disk checked: %d files, %.0f MB in %.1fs" % (d_files, d_mb, time.time() - ds))
    else:
        d_urls, d_sorted, d_queries, d_titles = set(), [], set(), set()

    rows = []
    hidden_normal = 0
    for u, hits in url_hits.items():
        in_hist, when = url_in_history(u, hist_urls, hist_sorted)
        normal = in_hist or url_on_disk(u, d_urls, d_sorted, d_queries)
        if normal and not args.show_history:
            hidden_normal += 1
            continue
        rows.append((when or url_first[u], "visited" if when else "found", u, "", url_src[u],
                     NORMAL if normal else INCOGNITO, hits))

    for t, srcs in title_src.items():
        normal = title_in_history(t, hist_titles) or t in d_titles
        if normal and not args.show_history:
            hidden_normal += 1
            continue
        rows.append((title_first[t], "found", "", t, srcs, NORMAL if normal else INCOGNITO, 0))
    if hidden_normal:
        log("%d non-incognito rows hidden: found in History or elsewhere in the profile on disk "
            "(--show-history to show)" % hidden_normal)

    if args.filter:
        f = args.filter.lower()
        rows = [r for r in rows if f in r[2].lower() or f in r[3].lower()]
    # One row per source: a title held by Discord and Explorer becomes a Discord row and an
    # Explorer row, so each source's evidence stands on its own.
    rows = [(ts, kind, u, t, {s}, h, hits)
            for ts, kind, u, t, srcs, h, hits in rows for s in sorted(srcs)]
    # Discord first, then Explorer, then Chrome; within each, incognito first, titles before URLs,
    # URLs by how many copies were found.
    rank = {"Discord": 0, "Explorer": 1, "Chrome": 2}
    rows.sort(key=lambda r: (rank.get(next(iter(r[4])), 3), r[5] != INCOGNITO, 0 if r[3] else 1,
                             -r[6], r[2], r[3]))

    print_table(rows, args.full)
    log("\n%d rows in %.0fs. %d processes could not be opened%s." % (
        len(rows), time.time() - t0, denied, " (run elevated to include them)" if denied else ""))
    log("'found' = time this tool recovered the row (visit time is not recoverable from memory); "
        "'visited' = last visit time from History. Copies = how many times the URL is in memory.")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["timestamp_utc", "timestamp_kind", "url", "page_title", "source", "mode", "copies"])
            for ts, kind, u, t, srcs, h, hits in rows:
                w.writerow([ts.strftime("%Y-%m-%d %H:%M:%S"), kind, u, t, "+".join(sorted(srcs)), h, hits])
        log("\nFull results (untruncated): %s" % args.csv)


def log(msg):
    print(msg, file=sys.stderr)


def print_table(rows, full=False):
    """One line per row, cut to fit the terminal so nothing wraps ('~' marks a cut).
    The CSV always has the full values. --full prints them in the terminal too."""
    def trunc(s, n):
        return s if full or len(s) <= n else s[:n - 1] + "~"

    uw = max([len("URL")] + [len(r[2]) for r in rows])
    tw = max([len("Page title")] + [len(r[3]) for r in rows])
    if not full:
        # Fixed columns (timestamp, kind, source, mode, copies and separators) take ~90 chars.
        room = max(40, shutil.get_terminal_size((160, 40)).columns - 91)
        uw = min(uw, max(20, room * 3 // 5))
        tw = min(tw, max(20, room - uw))
    fmt = "%-19s %-7s | %-*s | %-*s | %-23s | %-14s | %s"
    header = fmt % ("Timestamp (UTC)", "", uw, "URL", tw, "Page title", "Source", "Mode", "Copies")
    print(header)
    print("-" * len(header))
    for ts, kind, u, t, srcs, h, hits in rows:
        print(fmt % (ts.strftime("%Y-%m-%d %H:%M:%S"), kind, uw, trunc(u, uw), tw, trunc(t, tw),
                     "+".join(sorted(srcs)), h, hits or ""))


if __name__ == "__main__":
    main()
