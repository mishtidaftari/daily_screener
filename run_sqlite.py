#!/usr/bin/env python3
"""
Daily Delivery Volume Screener - data pipeline.

Logs in to Zerodha Kite, downloads daily candles for NSE equities, adds
delivery data from the NSE bhavcopy, computes indicators, and writes:

    data/index.json              one summary row per stock (dashboard table)
    data/symbols/<SYMBOL>.json   full history per stock (dashboard charts)

Environment variables (set them as GitHub Actions secrets):
    KITE_API_KEY, KITE_API_SECRET, KITE_USER_ID, KITE_PASSWORD, TOTP_SECRET
    KITE_ACCESS_TOKEN   (optional) skip login if you already have a token

Usage:
    python run_sqlite.py --no-raw-dump --max-output 2000
    python run_sqlite.py --max-symbols 50          # quick test
    python run_sqlite.py --universe-file symbols.txt

Dependencies: requests, pandas, numpy   (TOTP is done with the stdlib)
"""
import argparse
import base64
import csv
import hashlib
import hmac
import io
import json
import math
import os
import struct
import sys
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlparse

import numpy as np
import pandas as pd
import requests

# ----------------------------------------------------------------------
# Credentials
# ----------------------------------------------------------------------
API_KEY = os.getenv("KITE_API_KEY", "")
API_SECRET = os.getenv("KITE_API_SECRET", "")
USER_ID = os.getenv("KITE_USER_ID", "")
PASSWORD = os.getenv("KITE_PASSWORD", "")
TOTP_SECRET = os.getenv("TOTP_SECRET", "")
ACCESS_TOKEN = os.getenv("KITE_ACCESS_TOKEN", "")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
KITE_API = "https://api.kite.trade"
IST = timezone(timedelta(hours=5, minutes=30))


def log(*a):
    print(*a, flush=True)


# ----------------------------------------------------------------------
# TOTP (RFC 6238, stdlib only)
# ----------------------------------------------------------------------
def totp_now(secret: str) -> str:
    s = secret.replace(" ", "").upper()
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


# ----------------------------------------------------------------------
# Kite login
# ----------------------------------------------------------------------
def kite_login() -> str:
    """Automated login -> request_token -> access_token."""
    missing = [n for n, v in [("KITE_API_KEY", API_KEY), ("KITE_API_SECRET", API_SECRET),
                              ("KITE_USER_ID", USER_ID), ("KITE_PASSWORD", PASSWORD),
                              ("TOTP_SECRET", TOTP_SECRET)] if not v]
    if missing:
        sys.exit(f"Missing environment variables: {', '.join(missing)}")

    s = requests.Session()
    s.headers.update({"User-Agent": UA, "X-Kite-Version": "3"})

    r = s.get("https://kite.zerodha.com/connect/login",
              params={"v": "3", "api_key": API_KEY}, timeout=30)
    sess_id = parse_qs(urlparse(r.url).query).get("sess_id", [None])[0]

    r = s.post("https://kite.zerodha.com/api/login",
               data={"user_id": USER_ID, "password": PASSWORD}, timeout=30)
    j = r.json()
    if j.get("status") != "success":
        sys.exit(f"Kite login failed: {j.get('message')}")
    request_id = j["data"]["request_id"]

    r = s.post("https://kite.zerodha.com/api/twofa",
               data={"user_id": USER_ID, "request_id": request_id,
                     "twofa_value": totp_now(TOTP_SECRET), "twofa_type": "totp",
                     "skip_session": ""}, timeout=30)
    j = r.json()
    if j.get("status") != "success":
        sys.exit(f"Kite 2FA failed: {j.get('message')}")

    url = "https://kite.zerodha.com/connect/finish"
    params = {"api_key": API_KEY, "sess_id": sess_id} if sess_id else \
             {"api_key": API_KEY, "v": "3"}
    request_token = None
    for _ in range(10):
        r = s.get(url, params=params, allow_redirects=False, timeout=30)
        params = None
        loc = r.headers.get("Location")
        if not loc:
            break
        url = urljoin(url, loc)
        q = parse_qs(urlparse(url).query)
        if "request_token" in q:
            request_token = q["request_token"][0]
            break
    if not request_token:
        sys.exit("Could not obtain request_token. Check that your Kite app's "
                 "redirect URL is set and that the login flow did not change.")

    checksum = hashlib.sha256((API_KEY + request_token + API_SECRET).encode()).hexdigest()
    r = requests.post(f"{KITE_API}/session/token",
                      data={"api_key": API_KEY, "request_token": request_token,
                            "checksum": checksum},
                      headers={"X-Kite-Version": "3"}, timeout=30)
    j = r.json()
    if j.get("status") != "success":
        sys.exit(f"Token exchange failed: {j.get('message')}")
    log("Kite login OK")
    return j["data"]["access_token"]


def kite_headers(access_token: str) -> dict:
    return {"X-Kite-Version": "3", "Authorization": f"token {API_KEY}:{access_token}"}


# ----------------------------------------------------------------------
# Kite data
# ----------------------------------------------------------------------
class RateLimiter:
    def __init__(self, per_sec: float):
        self.interval = 1.0 / per_sec
        self.lock = threading.Lock()
        self.next = 0.0

    def wait(self):
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + self.interval
        time.sleep(max(0.0, t - now))


def load_instruments(access_token: str, raw_dir: Path | None) -> pd.DataFrame:
    r = requests.get(f"{KITE_API}/instruments/NSE",
                     headers=kite_headers(access_token), timeout=60)
    r.raise_for_status()
    if raw_dir:
        (raw_dir / "instruments_NSE.csv").write_text(r.text)
    df = pd.read_csv(io.StringIO(r.text))
    df = df[(df["segment"] == "NSE") & (df["instrument_type"] == "EQ")]
    return df.drop_duplicates("tradingsymbol").reset_index(drop=True)


def prefilter_by_quote(inst: pd.DataFrame, access_token: str,
                       min_price: float = 10.0, min_traded_value: float = 0.0) -> pd.DataFrame:
    """One quote call per 500 symbols -> drop penny / illiquid stocks before
    spending ~0.35s per symbol on historical candles.

    Kite quote gives last_price and day volume; last_price * volume approximates
    the day's traded value and is good enough to filter out the long tail."""
    syms = inst["tradingsymbol"].tolist()
    keep = {}
    for i in range(0, len(syms), 500):
        chunk = syms[i:i + 500]
        try:
            r = requests.get(f"{KITE_API}/quote", headers=kite_headers(access_token),
                             params=[("i", f"NSE:{s}") for s in chunk], timeout=60)
            r.raise_for_status()
            data = r.json().get("data", {})
        except Exception as e:
            log(f"  quote prefilter failed ({e}) - skipping prefilter")
            return inst
        for key, q in data.items():
            keep[key.split(":", 1)[1]] = (q.get("last_price") or 0, q.get("volume") or 0)
        time.sleep(1.1)                      # quote API: 1 request/second
    ok = {s for s, (px, v) in keep.items()
          if px >= min_price and (min_traded_value == 0 or px * v >= min_traded_value)}
    if not ok:                               # e.g. holiday: volume is 0 everywhere
        log("  prefilter matched nothing - skipping prefilter")
        return inst
    return inst[inst["tradingsymbol"].isin(ok)].reset_index(drop=True)


def fetch_history(token: int, access_token: str, limiter: RateLimiter,
                  start: str, end: str):
    url = f"{KITE_API}/instruments/historical/{token}/day"
    for attempt in range(4):
        limiter.wait()
        try:
            r = requests.get(url, headers=kite_headers(access_token),
                             params={"from": start, "to": end, "oi": 0}, timeout=30)
        except requests.RequestException:
            time.sleep(1.5 * (attempt + 1))
            continue
        if r.status_code == 200:
            candles = r.json().get("data", {}).get("candles", [])
            if not candles:
                return None
            df = pd.DataFrame(candles, columns=["ts", "open", "high", "low", "close", "volume"])
            df["date"] = df["ts"].str[:10]
            return df.drop(columns="ts")
        if r.status_code in (401, 403):
            raise RuntimeError(f"Kite auth/permission error: {r.text[:200]}")
        if r.status_code == 429:
            time.sleep(2 * (attempt + 1))
            continue
        time.sleep(1.0)
    return None


# ----------------------------------------------------------------------
# NSE delivery data (bhavcopy)
# ----------------------------------------------------------------------
def fetch_delivery(dates: list[str], raw_dir: Path | None) -> dict:
    """Returns {date: {symbol: (deliv_qty, deliv_per)}}. Empty on failure."""
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept": "*/*",
                      "Accept-Language": "en-US,en;q=0.9",
                      "Referer": "https://www.nseindia.com/"})
    try:
        s.get("https://www.nseindia.com", timeout=20)
    except requests.RequestException:
        pass

    out, fails = {}, 0
    for d in dates:
        dt = datetime.strptime(d, "%Y-%m-%d")
        url = ("https://nsearchives.nseindia.com/products/content/"
               f"sec_bhavdata_full_{dt:%d%m%Y}.csv")
        try:
            r = s.get(url, timeout=30)
            if r.status_code == 404:
                continue
            if r.status_code != 200 or not r.text:
                raise RuntimeError(f"HTTP {r.status_code}")
            if raw_dir:
                (raw_dir / f"bhav_{dt:%Y%m%d}.csv").write_text(r.text)
            df = pd.read_csv(io.StringIO(r.text))
            df.columns = [c.strip() for c in df.columns]
            df["SERIES"] = df["SERIES"].astype(str).str.strip()
            df = df[df["SERIES"].isin(["EQ", "BE", "BZ", "SM", "ST"])]
            df["SYMBOL"] = df["SYMBOL"].astype(str).str.strip()
            q = pd.to_numeric(df["DELIV_QTY"].astype(str).str.strip(), errors="coerce")
            p = pd.to_numeric(df["DELIV_PER"].astype(str).str.strip(), errors="coerce")
            out[d] = {sym: (a, b) for sym, a, b in zip(df["SYMBOL"], q, p)}
            fails = 0
        except Exception as e:
            fails += 1
            log(f"  delivery fetch failed for {d}: {e}")
            if fails >= 3:
                log("  NSE keeps failing - continuing without delivery data")
                break
        time.sleep(0.4)
    return out


# ----------------------------------------------------------------------
# Indicators
# ----------------------------------------------------------------------
def rnd(x, n=2):
    if x is None:
        return None
    try:
        x = float(x)
    except (TypeError, ValueError):
        return None
    if math.isnan(x) or math.isinf(x):
        return None
    return round(x, n)


def clip01(x):
    return float(min(max(x, 0.0), 1.0))


def analyze(sym: str, meta: dict, df: pd.DataFrame):
    """df columns: date, open, high, low, close, volume, deliv_qty, deliv_per."""
    if len(df) < 60:
        return None
    close, high, low, vol = df["close"], df["high"], df["low"], df["volume"]
    last, prev = close.iloc[-1], close.iloc[-2]
    if prev <= 0:
        return None
    pct = (last / prev - 1) * 100

    last_vol = vol.iloc[-1]
    avg_vol20 = vol.iloc[-21:-1].mean()
    vol_ratio = last_vol / avg_vol20 if avg_vol20 > 0 else np.nan

    dq, dp = df["deliv_qty"], df["deliv_per"]
    last_dq, last_dp = dq.iloc[-1], dp.iloc[-1]
    prior_dq, prior_dp = dq.iloc[-21:-1], dp.iloc[-21:-1]
    avg_dq20 = prior_dq.mean() if prior_dq.notna().sum() >= 5 else np.nan
    avg_dp20 = prior_dp.mean() if prior_dp.notna().sum() >= 5 else np.nan
    dq_ratio = last_dq / avg_dq20 if avg_dq20 and avg_dq20 > 0 else np.nan

    s20 = close.rolling(20).mean()
    s50 = close.rolling(50).mean()
    s200 = close.rolling(200).mean()
    above50 = bool(last > s50.iloc[-1]) if pd.notna(s50.iloc[-1]) else False
    above200 = bool(last > s200.iloc[-1]) if pd.notna(s200.iloc[-1]) else False
    golden = False
    if s200.notna().iloc[-21:].all():
        cond = (s50 > s200).iloc[-21:]
        golden = bool(cond.iloc[-1] and not cond.all())

    delta = close.diff()
    gain = delta.clip(lower=0).ewm(alpha=1 / 14, adjust=False).mean()
    loss = (-delta.clip(upper=0)).ewm(alpha=1 / 14, adjust=False).mean()
    rs = gain / loss.replace(0, np.nan)
    rsi = (100 - 100 / (1 + rs)).fillna(100.0)
    rsi14 = rsi.iloc[-1]

    pc = close.shift(1)
    tr = pd.concat([high - low, (high - pc).abs(), (low - pc).abs()], axis=1).max(axis=1)
    atr14 = tr.ewm(alpha=1 / 14, adjust=False).mean().iloc[-1]
    natr = atr14 / last * 100

    macd = close.ewm(span=12, adjust=False).mean() - close.ewm(span=26, adjust=False).mean()
    sig = macd.ewm(span=9, adjust=False).mean()
    d3 = (macd - sig).iloc[-3:]
    cross = None
    if d3.iloc[-1] > 0 and (d3.iloc[:-1] <= 0).any():
        cross = "bull"
    elif d3.iloc[-1] < 0 and (d3.iloc[:-1] >= 0).any():
        cross = "bear"

    hi52, lo52 = high.iloc[-252:].max(), low.iloc[-252:].min()
    off_hi = (last / hi52 - 1) * 100
    off_lo = (last / lo52 - 1) * 100

    breakout = bool(last > high.iloc[-21:-1].max())

    streak = 0
    for a, b in zip(close.iloc[::-1], close.iloc[-2::-1]):
        if a > b:
            streak += 1
        else:
            break

    rng = (high - low) / close * 100
    r_recent, r_before = rng.iloc[-10:].mean(), rng.iloc[-40:-10].mean()
    contraction = clip01(1 - r_recent / r_before) if r_before > 0 else 0
    v50 = vol.iloc[-50:].mean()
    dryup = clip01(1 - vol.iloc[-10:].mean() / v50) if v50 > 0 else 0
    if pd.notna(s200.iloc[-1]) and last > s50.iloc[-1] > s200.iloc[-1]:
        trend = 1.0
    elif above50:
        trend = 0.5
    else:
        trend = 0.0
    prox = clip01(1 - abs(min(off_hi, 0)) / 15)
    vcp = 100 * (0.30 * min(contraction / 0.5, 1) + 0.20 * min(dryup / 0.4, 1)
                 + 0.25 * trend + 0.25 * prox)

    vol_surge = bool(pd.notna(vol_ratio) and vol_ratio >= 2)
    del_breakout = bool(pd.notna(dq_ratio) and dq_ratio >= 2 and pd.notna(last_dp)
                        and pd.notna(avg_dp20) and last_dp > avg_dp20)

    return {
        "symbol": sym,
        "custom_symbol": meta["name"],
        "exch": meta["exch"],
        "sec_id": meta["sec_id"],
        "lot_units": meta["lot"],
        "last_date": df["date"].iloc[-1],
        "last_close": rnd(last),
        "pct_change": rnd(pct),
        "last_volume": int(last_vol),
        "traded_value": rnd(last * last_vol, 0),
        "traded_value_cr": rnd((last * last_vol) / 10_000_000, 2),
        "avg_volume_20": int(avg_vol20) if pd.notna(avg_vol20) else None,
        "volume_ratio": rnd(vol_ratio),
        "volume_surge_flag": vol_surge,
        "last_delivery_pct": rnd(last_dp, 1),
        "avg_delivery_pct_20": rnd(avg_dp20, 1),
        "last_delivery_volume": int(last_dq) if pd.notna(last_dq) else None,
        "avg_delivery_volume_20": int(avg_dq20) if pd.notna(avg_dq20) else None,
        "delivery_volume_ratio": rnd(dq_ratio),
        "delivery_breakout_flag": del_breakout,
        "rsi14": rnd(rsi14, 1),
        "atr14": rnd(atr14),
        "natr_pct": rnd(natr, 1),
        "macd": rnd(macd.iloc[-1], 3),
        "macd_signal": rnd(sig.iloc[-1], 3),
        "macd_cross": cross,
        "sma20": rnd(s20.iloc[-1]),
        "sma50": rnd(s50.iloc[-1]),
        "sma200": rnd(s200.iloc[-1]),
        "above_sma50": above50,
        "above_sma200": above200,
        "golden_cross": golden,
        "breakout_flag": breakout,
        "vcp_score": rnd(vcp, 1),
        "vcp_flag": bool(vcp >= 65),
        "consecutive_up_days": streak,
        "high_52w": rnd(hi52),
        "low_52w": rnd(lo52),
        "pct_off_high": rnd(off_hi),
        "pct_off_low": rnd(off_lo),
    }


def symbol_payload(sym: str, df: pd.DataFrame) -> dict:
    def col(c, n=2):
        return [rnd(x, n) for x in df[c]]
    return {
        "symbol": sym,
        "t": df["date"].tolist(),
        "o": col("open"), "h": col("high"), "l": col("low"), "c": col("close"),
        "v": [int(x) for x in df["volume"]],
        "delivery_per": col("deliv_per", 1),
        "delivery_volume": [int(x) if pd.notna(x) else None for x in df["deliv_qty"]],
    }


def dump_json(path: Path, obj):
    path.write_text(json.dumps(obj, separators=(",", ":"), allow_nan=False))


def save_sqlite(db_path: Path, rows: list[dict], histories: dict[str, dict], as_of: str):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    try:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA temp_store=MEMORY")
        con.execute("CREATE TABLE IF NOT EXISTS summary (symbol TEXT PRIMARY KEY, as_of TEXT NOT NULL, payload TEXT NOT NULL)")
        con.execute("CREATE TABLE IF NOT EXISTS history (symbol TEXT PRIMARY KEY, as_of TEXT NOT NULL, payload TEXT NOT NULL)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_summary_asof ON summary(as_of)")
        with con:
            con.executemany(
                "INSERT INTO summary(symbol,as_of,payload) VALUES(?,?,?) ON CONFLICT(symbol) DO UPDATE SET as_of=excluded.as_of,payload=excluded.payload",
                [(r["symbol"], as_of, json.dumps(r, separators=(",", ":"), allow_nan=False)) for r in rows]
            )
            con.executemany(
                "INSERT INTO history(symbol,as_of,payload) VALUES(?,?,?) ON CONFLICT(symbol) DO UPDATE SET as_of=excluded.as_of,payload=excluded.payload",
                [(sym, as_of, json.dumps(payload, separators=(",", ":"), allow_nan=False)) for sym, payload in histories.items()]
            )
            live = [r["symbol"] for r in rows]
            if live:
                marks = ",".join("?" for _ in live)
                con.execute(f"DELETE FROM summary WHERE symbol NOT IN ({marks})", live)
                con.execute(f"DELETE FROM history WHERE symbol NOT IN ({marks})", live)
        con.execute("PRAGMA optimize")
    finally:
        con.close()


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "data"),
                    help="output folder (default: ./data next to this script)")
    ap.add_argument("--db", default="", help="SQLite database path (default: <out>/screener.db)")
    ap.add_argument("--no-raw-dump", action="store_true",
                    help="do not save raw instruments / bhavcopy files")
    ap.add_argument("--universe-file", default="",
                    help="text file with one NSE symbol per line (default: all NSE EQ)")
    ap.add_argument("--max-symbols", type=int, default=0,
                    help="limit symbols for testing (before candle download)")
    ap.add_argument("--max-output", type=int, default=2000,
                    help="cap output to top-N by latest traded value (default: 2000)")
    ap.add_argument("--min-traded-value-cr", type=float, default=10.0,
                    help="minimum latest-session traded value in crore INR (default: 10)")
    ap.add_argument("--min-price", type=float, default=10.0,
                    help="prefilter minimum price in INR (default: 10)")
    ap.add_argument("--no-prefilter", action="store_true",
                    help="skip the quote prefilter (slower but thorough)")
    ap.add_argument("--history-days", type=int, default=320,
                    help="calendar days of candles (default: 320, enough for SMA200)")
    ap.add_argument("--delivery-days", type=int, default=30,
                    help="sessions of delivery data (default: 30)")
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()

    out = Path(args.out)
    db_path = Path(args.db) if args.db else out / "screener.db"
    syms_dir = out / "symbols"
    syms_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = None
    if not args.no_raw_dump:
        raw_dir = out / "raw"
        raw_dir.mkdir(exist_ok=True)

    access_token = ACCESS_TOKEN or kite_login()

    inst = load_instruments(access_token, raw_dir)
    if args.universe_file:
        wanted = {l.strip().upper() for l in Path(args.universe_file).read_text().splitlines()
                  if l.strip() and not l.startswith("#")}
        inst = inst[inst["tradingsymbol"].str.upper().isin(wanted)]
    log(f"Instruments listed: {len(inst)} NSE equities")
    if args.max_symbols:
        inst = inst.head(args.max_symbols)

    # ---- quote prefilter (fast) ---------------------------------------
    # One quote call per 500 symbols; drops penny/illiquid stocks before
    # spending ~0.35s per symbol on historical candles. Skipped when the
    # caller supplied an explicit universe.
    if not args.no_prefilter and not args.universe_file and len(inst) > 0:
        tv_threshold = args.min_traded_value_cr * 10_000_000 * 0.5  # 50% safety margin
        log(f"Prefiltering {len(inst)} symbols by quote "
            f"(min price ₹{args.min_price}, ~min traded ₹{args.min_traded_value_cr*0.5:.1f} Cr)...")
        t_pf = time.time()
        before = len(inst)
        inst = prefilter_by_quote(inst, access_token, args.min_price, tv_threshold)
        log(f"  prefilter: {before} -> {len(inst)} symbols in {time.time()-t_pf:.0f}s")
        if len(inst) == 0:
            sys.exit("Prefilter removed everything. Re-run with --no-prefilter.")

    log(f"Universe to scan: {len(inst)} NSE equities "
        f"(~{len(inst) / 2.8 / 60:.0f} min for candles)")

    now = datetime.now(IST)
    start = (now - timedelta(days=args.history_days)).strftime("%Y-%m-%d 00:00:00")
    end = now.strftime("%Y-%m-%d 23:59:59")
    limiter = RateLimiter(2.8)          # Kite historical API: ~3 requests/second

    # ---- candles ------------------------------------------------------
    frames, metas = {}, {}
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {}
        for rec in inst.itertuples(index=False):
            metas[rec.tradingsymbol] = {"name": (rec.name if isinstance(rec.name, str) else ""),
                                        "exch": rec.exchange, "sec_id": int(rec.exchange_token),
                                        "lot": int(rec.lot_size)}
            futs[ex.submit(fetch_history, int(rec.instrument_token), access_token,
                           limiter, start, end)] = rec.tradingsymbol
        for i, fut in enumerate(as_completed(futs), 1):
            sym = futs[fut]
            try:
                df = fut.result()
            except RuntimeError as e:
                sys.exit(str(e))
            if df is not None and len(df):
                frames[sym] = df
            if i % 200 == 0:
                log(f"  candles {i}/{len(futs)}  ({time.time() - t0:.0f}s)")
    log(f"Candles downloaded for {len(frames)} symbols in {time.time() - t0:.0f}s")
    if not frames:
        sys.exit("No candle data returned. Is the Kite historical data add-on active?")

    # ---- delivery -----------------------------------------------------
    all_dates = sorted(set(d for df in frames.values() for d in df["date"]))
    latest = all_dates[-1]
    delivery = fetch_delivery(all_dates[-args.delivery_days:], raw_dir)
    log(f"Delivery data for {len(delivery)} sessions")

    # ---- analyse ------------------------------------------------------
    rows = []
    histories = {}
    latest_dt = datetime.strptime(latest, "%Y-%m-%d")
    for sym, df in frames.items():
        if (latest_dt - datetime.strptime(df["date"].iloc[-1], "%Y-%m-%d")).days > 3:
            continue
        df = df.copy()
        q, p = [], []
        for d in df["date"]:
            v = delivery.get(d, {}).get(sym)
            q.append(v[0] if v else np.nan)
            p.append(v[1] if v else np.nan)
        df["deliv_qty"], df["deliv_per"] = q, p

        latest_traded_value = float(df["close"].iloc[-1]) * float(df["volume"].iloc[-1])
        min_traded_value = args.min_traded_value_cr * 10_000_000
        if latest_traded_value < min_traded_value:
            continue

        row = analyze(sym, metas[sym], df)
        if row is None:
            continue
        rows.append(row)
        histories[sym] = symbol_payload(sym, df)

    # ---- sort + cap to top N by traded value --------------------------
    rows.sort(key=lambda r: r.get("traded_value_cr") or 0, reverse=True)
    total_before_cap = len(rows)
    if args.max_output and len(rows) > args.max_output:
        rows = rows[:args.max_output]
        keep = {r["symbol"] for r in rows}
        histories = {k: v for k, v in histories.items() if k in keep}
    log(f"Analysed {total_before_cap} qualifying stocks; "
        f"writing top {len(rows)} to index.json")

    # ---- write symbol files (only the ones in output) + clean stale ---
    for sym, payload in histories.items():
        dump_json(syms_dir / f"{sym}.json", payload)
    existing = {p.stem for p in syms_dir.glob("*.json")}
    stale = existing - set(histories.keys())
    for s in stale:
        (syms_dir / f"{s}.json").unlink()
    if stale:
        log(f"Removed {len(stale)} stale symbol files")

    dump_json(out / "index.json", {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "as_of": latest,
        "count": len(rows),
        "rows": rows,
    })
    log(f"Wrote {len(rows)} stocks (traded value ≥ ₹{args.min_traded_value_cr:g} Cr, "
        f"top {args.max_output}) to {out / 'index.json'}")
    save_sqlite(db_path, rows, histories, latest)
    log(f"Updated SQLite database: {db_path} ({len(rows)} summaries, {len(histories)} histories)")


if __name__ == "__main__":
    main()
