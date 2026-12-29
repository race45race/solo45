#!/usr/bin/env python3
"""Solo Mining Dashboard: a live view of an Umbrel solo-mining fleet.

Reads the Bitcoin Core log as it is written (and a ckpool log, if another pool
such as Go Brrr runs on the same Umbrel), polls Bitaxe (AxeOS HTTP API) and
Braiins OS (CGMiner API, port 4028) miners and the Solo45 pool, and serves one
page plus a Server-Sent Events stream. It changes Solo45's settings only when
the user asks, and can send phone alerts through ntfy. It never talks to anything
outside your network except the ntfy server you choose for alerts.
"""
import base64
import collections
import ctypes
import gzip
import json
import math
import os
import queue
import random
import re
import ssl
import hashlib
import signal
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

import zmqsub

HOME = os.path.expanduser("~")
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SOLO45_DASH_DATA") or BASE  # config.json and the saved history
NODE_DIR = os.environ.get("BITCOIN_DATA_DIR") or HOME + "/umbrel/app-data/bitcoin/data/bitcoin"
SOLO45 = os.environ.get("SOLO45_API_BASE") or "http://127.0.0.1:3380"
CFG_PATH = os.path.join(DATA, "config.json")
HISTORY_PATH = os.path.join(DATA, "history.json")
BLOCKS_PATH = os.path.join(DATA, "blocks.json")
DAILY_PATH = os.path.join(DATA, "best_today.json")
BEST_HISTORY_PATH = os.path.join(DATA, "best_history.json")
WORK_PATH = os.path.join(DATA, "work.json")
KNOWN_PATH = os.path.join(DATA, "known_miners.json")
TEMPS_PATH = os.path.join(DATA, "temps.json")
VOLT_PATH = os.path.join(DATA, "volt_floors.json")  # each Bitaxe's known lowest safe core voltage
TUNING_PATH = os.path.join(DATA, "tuning_history.json")  # each Bitaxe's speed/voltage changes, before and after
EVER_PATH = os.path.join(DATA, "best_ever.json")  # each miner's highest best share seen (survives miner restarts)
ROUND_PATH = os.path.join(DATA, "best_round.json")  # each miner's best share since the owner last pressed Refresh
NTFY_TOKEN_PATH = os.path.join(DATA, "ntfy_token")  # only for a password-protected ntfy server
WEEK_PATH = os.path.join(DATA, "week.json")  # this week's numbers for the Sunday report
PAYOUTS_PATH = os.path.join(DATA, "payouts.json")  # payments the watched addresses received (looked up, opt-in)

CFG = {
    "port": 8099,
    "bitcoin_log": NODE_DIR + "/debug.log",
    "ckpool_log": os.environ.get("GOBRRR_LOG") or "",  # a ckpool-based pool's log (e.g. Go Brrr), for its timings
    "miners": [],   # extra miner IPs, on top of those connected to Solo45 (or found in a ckpool log)
    "ignore": [],   # miner IPs to leave out entirely
    "resting": [],  # miner IPs switched off on purpose: shown as Resting, no alerts; cleared when they answer again
    "avalon_fan": {},     # Avalon IP -> fixed fan % set on the dashboard
    "avalon_target": {},  # Avalon IP -> chip temperature (°C) the dashboard holds by adjusting the fan
    "pools": {"23334": "Datum", "21420": "Go Brrr", "21422": "Go Brrr (high diff)", "3333": "Solo45",
              "3346": "Solo45 Core"},
    "poll_seconds": 5,
    "solo45_api": SOLO45 + "/api",
    "solo45_settings_api": SOLO45 + "/api/worker",
    "solo45_pool_settings_api": SOLO45 + "/api/settings",
    "solo45_policy_api": SOLO45 + "/api/policy",
    "solo45_payout_api": SOLO45 + "/api/payout",
    "solo45_shares_api": SOLO45 + "/api/shares",
    "rpc_url": "http://127.0.0.1:8332/",
    "rpc_cookie": NODE_DIR + "/.cookie",
    "rpc_user": "",  # when set, used instead of the cookie file
    "rpc_pass": "",
    "zmq_hashblock": "",  # e.g. tcp://10.21.21.8:28334: new blocks straight from the node, no log reading needed
    "kwh_price": 0.12,  # price per kWh for the electricity cost figures; set on the dashboard
    "currency": "$",    # symbol shown with costs
    "timezone": "",     # the user's time zone, taken from their browser, e.g. America/Chicago ("" = the server's)
    # addresses whose payments the Payouts card shows (off until the user enters one: it asks a public server)
    "payout_watch": {"btc": "", "bch": ""},
    # phone alerts through ntfy (https://ntfy.sh or your own server); off until the user turns them on
    "notify": {"on": False, "server": "https://ntfy.sh", "topic": "", "after_min": 10, "click": "",
               "events": {"block": True, "best": True, "offline": True, "hot": True, "node": True, "weekly": True}},
}
if os.path.exists(CFG_PATH):
    with open(CFG_PATH) as f:
        _user = json.load(f)
    _user.pop("ai", None)  # settings of the AI assistant that versions before 0.1.50 had; no longer used
    _notify = _user.pop("notify", {})
    CFG["notify"]["events"].update(_notify.pop("events", {}))
    CFG["notify"].update(_notify)
    CFG.update(_user)
for _var, _key, _kind in (("SOLO45_DASH_PORT", "port", int), ("BITCOIN_RPC_URL", "rpc_url", str),
                          ("BITCOIN_RPC_USER", "rpc_user", str), ("BITCOIN_RPC_PASS", "rpc_pass", str),
                          ("BITCOIN_ZMQ_HASHBLOCK", "zmq_hashblock", str)):
    if os.environ.get(_var):  # environment settings (used by the Umbrel app) win over config.json
        CFG[_key] = _kind(os.environ[_var])

try:  # glibc keeps memory that Python freed in per-thread pools; malloc_trim hands it back (absent elsewhere)
    malloc_trim = ctypes.CDLL("libc.so.6").malloc_trim
except (OSError, AttributeError):
    malloc_trim = None

lock = threading.RLock()
subscribers = set()
fast_poll_until = 0.0
new_block = threading.Event()  # wakes the miner poller the moment a block arrives
braiins_wake = threading.Event()  # wakes the Braiins work-counter loop the moment a block arrives

S = {
    "started": time.time(),
    "tip": None,
    "blocks": [],        # newest first
    "gobrrr": {},        # latest ckpool pool/user stats
    "ck_workers": {},    # ip -> {worker, last_auth, last_drop}
    "miners": {},        # ip -> latest poll result
    "netdiff": None,
    "reward_sats": None,
    "history": [],       # [unix_ts, total_ths, {pool: ths}]
    "found": [],         # block-solve log lines, hopefully one day
    "solo45": {"up": False},  # latest Solo45 pool API reply
    "shares": collections.deque(maxlen=200),  # live share feed from Solo45, oldest first
    "daily": {},         # {"date", "miners": {name: {"best", "at", "hashes"}}}: best share today
    "round": {},         # {"since", "miners": {name: {"best", "at"}}}: best share since the last Refresh
    "best_history": [],  # one entry per finished day: {"date", "best", "name", "typical", "miners"}
    "ever": {},          # name -> the highest best share seen for that miner, ever
    "work": {},          # {"month", "hashes", "since", "prev"}: fleet hashes this month
    "temps": {},         # name -> [[t, chip, vr, online], ...] every 5 minutes for 24 h
    "node": {},          # node, network, difficulty-adjustment and halving stats
    "notify_log": [],    # the last phone alerts sent, newest first: {"t", "title"}
    "week": {},          # {"start", "sent", "miners": {name: {n, up, ths, wh, acc, rej, last}}}: the weekly report
    "payouts": {},       # coin -> {"addr", "checked", "error", "rx": [[t, sats, coinbase, txid], ...]}
}
ck_pending = {}          # block hash -> ckpool "Block hash changed" time (ms)
solo_pending = {}        # block hash -> time (ms) Solo45 sent work on top of it
work_changes = collections.deque(maxlen=50)  # (ms, ip): a Braiins miner received new work


def note_switch(blk, ip, t):
    """Record that the miner at ip got work for blk at time t (ms); call with lock held."""
    m = S["miners"].get(ip) or {}
    name = m.get("name")
    if not name or name in blk["miners"]:
        return
    ms = t - blk["seen_ms"]
    blk["miners"][name] = ms
    if m.get("pool") == "Datum" and (blk.get("datum_ms") is None or ms < blk["datum_ms"]):
        blk["datum_ms"] = ms


def now_ms():
    return int(time.time() * 1000)


def local_now():
    """Now on the user's clock, so "today" and "this month" start at their midnight (the app itself runs on UTC)."""
    if CFG.get("timezone"):
        try:
            return datetime.now(ZoneInfo(CFG["timezone"]))
        except Exception:
            pass
    return datetime.now().astimezone()


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def broadcast(event, data):
    msg = "event: %s\ndata: %s\n\n" % (event, json.dumps(data, separators=(",", ":")))
    for q in list(subscribers):
        try:
            q.put_nowait(msg)
        except queue.Full:
            # a viewer that stopped reading (a closed tab or a sleeping phone, while the Umbrel proxy keeps the
            # connection open): stop queueing for it; its connection closes when the write timeout hits
            subscribers.discard(q)


# ---------------------------------------------------------------- log tailing

def tail(path, on_line, start_at_end=True):
    """Follow a log file forever, surviving rotation and truncation."""
    f, inode, buf = None, None, ""
    while True:
        try:
            if f is None:
                f = open(path, "r", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
                if start_at_end:
                    f.seek(0, 2)
                start_at_end = False  # a rotated file is read from its start
                buf = ""
            chunk = f.readline()
            if chunk:
                buf += chunk
                if buf.endswith("\n"):
                    line, buf = buf.rstrip("\n"), ""
                    try:
                        on_line(line, True)
                    except Exception as e:  # never let one bad line kill the tail
                        print("line error:", e, flush=True)
                continue
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < f.tell():
                f.close()
                f = None
                continue
            time.sleep(0.02)
        except OSError:
            f = None
            time.sleep(2)


def read_tail_lines(path, max_bytes):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read().decode("utf-8", "replace")
        lines = data.split("\n")
        return lines[1:] if size > max_bytes else lines
    except OSError:
        return []


UPDATETIP = re.compile(
    r"^(\S+?)Z? UpdateTip: new best=([0-9a-f]{64}) height=(\d+) .*?tx=(\d+) date='([^']+)'")


def iso_ms(s):
    s = s.rstrip("Z")
    fmt = "%Y-%m-%dT%H:%M:%S.%f" if "." in s else "%Y-%m-%dT%H:%M:%S"
    return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp() * 1000)


def on_node_line(line, live):
    m = UPDATETIP.search(line)
    if m:
        add_block(int(m.group(3)), m.group(2), now_ms() if live else iso_ms(m.group(1)), iso_ms(m.group(5)), live)


def on_new_tip(bhash, seen_ms, live=True):
    """A new best block announced by the node (ZMQ or RPC polling)."""
    with lock:
        if S["tip"] and S["tip"]["hash"] == bhash:
            return
    hdr = rpc("getblockheader", bhash)
    add_block(hdr["height"], bhash, seen_ms, hdr["time"] * 1000, live)


def tip_from_feed(bhash):
    """One new block from the ZMQ feed. A node RPC hiccup must not drop the feed itself."""
    seen = now_ms()
    for wait in (0.5, 1, 2, None):
        try:
            return on_new_tip(bhash, seen)
        except Exception as e:
            if wait is None:
                print("new block %s not read: %s" % (bhash, e), flush=True)
                return
            time.sleep(wait)


def add_block(height, bhash, seen_ms, mined_ms, live):
    blk = {
        "height": height,
        "hash": bhash,
        "seen_ms": seen_ms,
        "mined_ms": mined_ms,
        "live": live,
        "gobrrr_ms": None,
        "solo45_ms": None,
        "datum_ms": None,
        "miners": {},
    }
    global fast_poll_until
    with lock:
        if S["tip"] and S["tip"]["hash"] == bhash:
            return
        if bhash in ck_pending:
            blk["gobrrr_ms"] = ck_pending.pop(bhash) - blk["seen_ms"]
        if live and bhash in solo_pending:
            t, build_ms = solo_pending.pop(bhash)
            if abs(t - blk["seen_ms"]) < 60000:  # a stale switch time (a pool restart, a missed block) isn't this block's
                blk["solo45_ms"], blk["solo45_build_ms"] = t - blk["seen_ms"], build_ms
        if live:
            # a Braiins miner may have received the new work just before we read the log line.
            # Keep the window short: a routine Datum refresh ~0.3 s earlier was once miscounted.
            for t, ip in list(work_changes):
                if blk["seen_ms"] - 150 <= t <= blk["seen_ms"]:
                    note_switch(blk, ip, t)
        S["tip"] = blk
        S["blocks"].insert(0, blk)
        del S["blocks"][50:]
        if live:
            fast_poll_until = time.time() + 8  # Bitaxes switch within ~1 s; 8 s leaves plenty of margin
            new_block.set()
            braiins_wake.set()
    if live:
        broadcast("block", blk)
        save_blocks()


CK_LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\] (.*)$")
CK_AUTH = re.compile(r"(Authorised|Dropped) client \d+ ([\d.]+) .*?worker [^.\s]+\.(\S+)")


def ck_ms(ts):
    return int(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f")
               .replace(tzinfo=timezone.utc).timestamp() * 1000)


def on_ck_line(line, live):
    m = CK_LINE.match(line)
    if not m:
        return
    ts, msg = m.group(1), m.group(2)
    if msg.startswith("Block hash changed to "):
        bhash, t = msg.split()[-1], ck_ms(ts)
        with lock:
            for b in S["blocks"]:
                if b["hash"] == bhash:
                    b["gobrrr_ms"] = t - b["seen_ms"]
                    break
            else:
                ck_pending[bhash] = t
                if len(ck_pending) > 50:
                    ck_pending.pop(next(iter(ck_pending)))
        if live:
            broadcast("gobrrr_work", {"hash": bhash, "t": t})
            save_blocks()
    elif msg.startswith("Pool:{") or msg.startswith("User "):
        try:
            payload = json.loads(msg[msg.index("{"):])
        except ValueError:
            return
        with lock:
            key = "pool" if msg.startswith("Pool:") else "user"
            S["gobrrr"].setdefault(key, {}).update(payload)
            S["gobrrr"]["updated_ms"] = ck_ms(ts)
    elif "Authorised client" in msg or "Dropped client" in msg:
        a = CK_AUTH.search(msg)
        if a:
            with lock:
                w = S["ck_workers"].setdefault(a.group(2), {})
                w["worker"] = a.group(3)
                w["last_auth" if a.group(1) == "Authorised" else "last_drop"] = ck_ms(ts)
    elif re.search(r"BLOCK ACCEPTED|Solved and confirmed block|Possible block solve", msg, re.I):
        with lock:
            S["found"].append({"t": ck_ms(ts), "msg": msg[:300]})
        if live:
            broadcast("found", {"t": ck_ms(ts), "msg": msg[:300]})


# ------------------------------------------------------------------- Solo45

def solo45_loop():
    """Poll the Solo45 pool API; time its block switches against the node log."""
    seen_found = set()
    last_seq, last_uptime = 0, 0.0
    while True:
        try:
            d = http_json(CFG["solo45_api"], timeout=3, headers=pool_headers())
            if d.get("uptime", 0) < last_uptime:
                last_seq = 0  # the pool restarted, so its share numbers start again at 1
            last_uptime = d.get("uptime", 0)
            new = http_json("%s?since=%d" % (CFG["solo45_shares_api"], last_seq), timeout=3, headers=pool_headers())["shares"]
            if new:
                last_seq = new[-1]["seq"]
                with lock:
                    S["shares"].extend(new)
                    # Solo45 sees every share, so its miners' best of the day is exact
                    today = local_now().strftime("%Y-%m-%d")
                    if S["daily"].get("date") == today:
                        for sh in new:
                            rec = S["daily"]["miners"].get(sh["worker"])
                            if rec is not None and not sh["rejected"] and (sh["share"] or 0) > rec["best"] \
                                    and sh["t"] >= S["daily"].get("since", 0):
                                rec["best"], rec["at"] = sh["share"], sh["t"]
                    note_round_shares(new)
                broadcast("shares", new)
            p = d["pool"]
            sw = p.get("last_switch")
            with lock:
                S["solo45"] = dict(p, up=True, workers=d["workers"], checked=time.time())
                if p.get("network_diff"):  # from your own node: the Bitcoin difficulty, whatever pool a miner is on
                    S["netdiff"] = p["network_diff"]
                if p.get("reward"):
                    S["reward_sats"] = p["reward"]
                if sw and sw.get("workers") and p.get("prev"):  # 0 workers = pool (re)start
                    t = int(sw["at"] * 1000)
                    for b in S["blocks"]:
                        if b["hash"] == p["prev"]:
                            if b["live"] and b.get("solo45_ms") is None and abs(t - b["seen_ms"]) < 60000:
                                b["solo45_ms"] = t - b["seen_ms"]
                                b["solo45_build_ms"] = sw.get("ms")
                            break
                    else:
                        solo_pending[p["prev"]] = (t, sw.get("ms"))
                        while len(solo_pending) > 20:
                            solo_pending.pop(next(iter(solo_pending)))
                for blk in p.get("blocks") or []:
                    if blk["hash"] not in seen_found:
                        seen_found.add(blk["hash"])
                        msg = APP_NAME + ": block %d by %s, node said %s" % (
                            blk["height"], blk["worker"], blk["result"] or "accepted")
                        S["found"].append({"t": int(blk["at"] * 1000), "msg": msg})
        except (OSError, ValueError) as e:  # Solo45 really didn't answer (or sent something unreadable)
            err = str(e)[:120]
            if isinstance(e, urllib.error.HTTPError) and e.code == 403:
                err = "the pool turned the dashboard away: give both the same SOLO45_API_TOKEN"
            with lock:
                S["solo45"] = dict(S["solo45"], up=False, error=err)
        except Exception as e:  # a bug in this loop is not a pool outage: log it, don't raise the alarm
            print("solo45_loop error: %r" % e, flush=True)
        time.sleep(1)


# --------------------------------------------------------------------- node

def rpc(method, *params):
    if CFG["rpc_user"]:
        auth = base64.b64encode(("%s:%s" % (CFG["rpc_user"], CFG["rpc_pass"])).encode()).decode()
    else:
        with open(CFG["rpc_cookie"]) as f:
            auth = base64.b64encode(f.read().strip().encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(CFG["rpc_url"], body, {"Content-Type": "text/plain", "Authorization": "Basic " + auth})
    with urllib.request.urlopen(req, timeout=10) as r:
        reply = json.load(r)
    if reply.get("error"):
        raise RuntimeError(reply["error"])
    return reply["result"]


def zmq_loop(url):
    """New blocks the moment the node connects them, from its ZMQ feed (zmqpubhashblock)."""
    host, port = url.replace("tcp://", "").rsplit(":", 1)
    while True:
        sub = None
        try:
            sub = zmqsub.ZmqSub(host, int(port))
            print("listening for new blocks on %s" % url, flush=True)
            while True:
                parts = sub.recv()
                if len(parts) >= 2 and parts[0] == b"hashblock":
                    tip_from_feed(parts[1].hex())
        except Exception as e:
            print("block feed (%s): %s; retrying in 5 s" % (url, e), flush=True)
        finally:
            if sub:
                sub.close()
        time.sleep(5)


def tip_poll_loop():
    """Without ZMQ or the node's log: ask the node for its best block every second."""
    first = True
    while True:
        try:
            on_new_tip(rpc("getbestblockhash"), now_ms(), live=not first)  # the first one wasn't seen arriving
            first = False
        except Exception:
            pass
        time.sleep(1)


def node_loop():
    """Every 30 s: sync status, peers, mempool, the coming difficulty adjustment and the halving."""
    period_start = {}  # height -> time of the first block of the current 2016-block period
    while True:
        try:
            bc, net, mp = rpc("getblockchaininfo"), rpc("getnetworkinfo"), rpc("getmempoolinfo")
            h = bc["blocks"]
            tip_time = rpc("getblockheader", bc["bestblockhash"])["time"]
            start = h - h % 2016
            if start not in period_start:
                period_start.clear()
                period_start[start] = rpc("getblockheader", rpc("getblockhash", start))["time"]
            done = h - start
            avg = (tip_time - period_start[start]) / done if done else 600.0
            left = 2016 - done
            halving = (h // 210000 + 1) * 210000
            with lock:
                S["node"] = {
                    "ok": True, "height": h, "headers": bc["headers"],
                    "synced": not bc["initialblockdownload"] and bc["verificationprogress"] > 0.9999,
                    "peers_in": net["connections_in"], "peers_out": net["connections_out"], "version": net["subversion"],
                    "mempool_tx": mp["size"], "mempool_mb": mp["bytes"] / 1e6, "mempool_fees": mp.get("total_fee"),
                    "size_gb": bc.get("size_on_disk", 0) / 1e9,
                    "adj_blocks_done": done, "adj_blocks_left": left, "adj_avg_min": avg / 60,
                    "adj_change_pct": (600 / avg - 1) * 100 if avg else None, "adj_eta_s": left * avg,
                    "halving_height": halving, "halving_blocks_left": halving - h, "halving_eta_s": (halving - h) * 600,
                    "subsidy_now": 50 / 2 ** (h // 210000), "subsidy_next": 50 / 2 ** (h // 210000 + 1),
                    "checked": time.time(),
                }
        except Exception as e:
            with lock:
                S["node"] = dict(S["node"], ok=False, error=str(e)[:120])
        time.sleep(30)


# ------------------------------------------------------------- miner polling

def http_json(url, timeout=3, headers=None):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=timeout) as r:
        return json.load(r)


def pool_headers():
    """The Umbrel app's shared secret, which the pool's API asks for (for reading too, since v0.1.20)."""
    token = os.environ.get("SOLO45_API_TOKEN")
    return {"X-Solo45-Token": token} if token else {}


def cgminer(ip, cmd, timeout=3):
    with socket.create_connection((ip, 4028), timeout=timeout) as s:
        s.sendall(json.dumps({"command": cmd}).encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode("utf-8", "replace").strip("\x00 \n"))


SUFFIX = {"k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}


def as_num(v):
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        m = re.match(r"^\s*([\d.]+)\s*([kKMGTPE]?)", v)
        if m:
            return float(m.group(1)) * SUFFIX.get(m.group(2), 1)
    return None


STRATUM_PORT = os.environ.get("SOLO45_STRATUM_PORT") or "3333"  # the port miners use for Solo45 (the app sets it)
# The name of this dashboard's own pool, shown everywhere ("Solo45", or "Solo45 Core" inside the Solo45 Core app), and
# any extra ports that also count as it (SOLO45_OWN_PORTS).
APP_NAME = (os.environ.get("SOLO45_APP_NAME") or "Solo45").strip()[:40] or "Solo45"
EXTRA_OWN_PORTS = {x.strip() for x in (os.environ.get("SOLO45_OWN_PORTS") or "").split(",") if x.strip()}


PRIVATE_172 = re.compile(r"172\.(1[6-9]|2[0-9]|3[01])\.")  # only 172.16-31 is private


def pool_name(host, port):
    # any scheme (stratum+tcp://, stratum2+tcp://, ...); a port written into the host; anything after a slash
    host = re.sub(r"^[a-z0-9+.-]*://", "", (host or "").strip(), flags=re.I).split("/")[0]
    if ":" in host and not port:
        host, port = host.rsplit(":", 1)
    port = re.match(r"\d*", str(port or "")).group(0)
    private = host.startswith(("192.168.", "10.")) or bool(PRIVATE_172.match(host)) or host.endswith(".local")
    if private and (port == str(STRATUM_PORT) or port in EXTRA_OWN_PORTS):
        return APP_NAME
    if private and str(port) in CFG["pools"]:
        return CFG["pools"][str(port)]
    return host or "?"


def chip_temp(i):
    """A Bitaxe's chip temperature: the hotter of its sensors (a Hex reports temp and temp2; others temp2 0 or -1)."""
    vals = [v for v in (i.get("temp"), i.get("temp2")) if isinstance(v, (int, float)) and v > 0]
    return max(vals) if vals else i.get("temp")


def poll_bitaxe(ip):
    i = http_json("http://%s/api/system/info" % ip)
    return {
        "kind": "bitaxe",
        "name": i.get("hostname") or ip,
        "model": "Bitaxe " + str(i.get("ASICModel") or ""),
        "ths_now": (i.get("hashRate") or 0) / 1000,
        "ths": (i.get("hashRate_1m") or i.get("hashRate") or 0) / 1000,
        "ths_long": (i.get("hashRate_10m") or 0) / 1000,
        "expected_ths": (i.get("expectedHashrate") or 0) / 1000,
        "temp": chip_temp(i),  # a Bitaxe Hex has two chip sensors: the hotter one, like its own page
        "temp2": i.get("vrTemp"),
        "power": i.get("power"),
        "fan": i.get("fanspeed"),
        "best": as_num(i.get("bestDiff")),
        "best_session": as_num(i.get("bestSessionDiff")),
        "accepted": i.get("sharesAccepted"),
        "rejected": i.get("sharesRejected"),
        "height": i.get("blockHeight"),
        "uptime": i.get("uptimeSeconds"),
        "pool": pool_name(i.get("stratumURL"), i.get("stratumPort")),
        "on_fallback": bool(i.get("isUsingFallbackStratum")),
        "user": i.get("fallbackStratumUser") if i.get("isUsingFallbackStratum") else i.get("stratumUser"),
        "netdiff": as_num(i.get("networkDifficulty")),
        "reward_sats": i.get("coinbaseValueTotalSatoshis"),
        "block_found": bool(i.get("blockFound")),
        "version": i.get("version"),
        "wifi_rssi": i.get("wifiRSSI"),
        # for the tuning report (read from this same poll: nothing extra is asked of the miner)
        "asic": i.get("ASICModel"),
        "board": i.get("boardVersion"),
        "frequency": i.get("frequency"),
        "core_mv": i.get("coreVoltage"),
        "max_power": i.get("maxPower"),
        "err_pct": i.get("errorPercentage"),
        "asic_errors": asic_error_count(i),
        "domains": asic_domains(i),
        # overheat safe mode: AxeOS stops mining, sets the fan to a fixed 100% and comes back with lower settings
        "fan_auto": i.get("autofanspeed"),
        "fan_manual": i.get("manualFanSpeed"),
        "overheat": bool(i.get("overheat_mode")),
    }


def asic_domains(info):
    """The hashrate of each hashing domain of each chip (a BM1370 has 4), or None when not reported."""
    mon = info.get("hashrateMonitor")
    asics = mon.get("asics") if isinstance(mon, dict) else None
    if not isinstance(asics, list) or not asics:
        return None
    out = []
    for a in asics:
        doms = a.get("domains") if isinstance(a, dict) else None
        if not isinstance(doms, list) or not doms or not all(isinstance(d, (int, float)) and not isinstance(d, bool) for d in doms):
            return None
        out.extend(float(d) for d in doms)
    return out


def asic_error_count(info):
    """The Bitaxe's running chip error count, or None when it doesn't report a complete set of per-chip counters.
    While it reconnects to its pool AxeOS can briefly report an empty or partial list, which must not read as a
    lower count."""
    mon = info.get("hashrateMonitor")
    asics = mon.get("asics") if isinstance(mon, dict) else None
    if not isinstance(asics, list) or not asics:
        return None
    counts = [a.get("errorCount") if isinstance(a, dict) else None for a in asics]
    if any(isinstance(c, bool) or not isinstance(c, (int, float)) for c in counts):
        return None
    return sum(counts)

BRAIINS_METRICS_S = 30  # how often to read a Braiins miner's metrics page (16 KB gzipped)
BRAIINS_METRICS_RETRY_S = 600  # a miner without one (older Braiins OS) is asked again after this long
braiins_metrics_cache = {}  # ip -> {"at", "ok", "psu_w", "psu_v"}


def parse_braiins_metrics(text):
    """The PSU's own readings from Braiins OS's Prometheus page (port 8081): measured watts (0 when the PSU
    doesn't report them) and the measured output voltage."""
    out = {"psu_w": None, "psu_v": None}
    for line in text.splitlines():
        if line.startswith('miner_power{') and 'type="psu"' in line:
            out["psu_w"] = float(line.split("}", 1)[1].split()[0])
        elif line.startswith('shared_psu_voltage{') and 'type="feedback"' in line:
            out["psu_v"] = float(line.split("}", 1)[1].split()[0])
    return out


def http_text(url, timeout=3):
    req = urllib.request.Request(url, headers={"Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(2_000_000)
        return (gzip.decompress(body) if r.headers.get("Content-Encoding") == "gzip" else body).decode("utf-8", "replace")


def braiins_metrics(ip, now=None):
    """The PSU readings for a Braiins miner, read at most every 30 s; {} when its metrics page can't be read."""
    now = time.time() if now is None else now
    c = braiins_metrics_cache.get(ip)
    if c and now - c["at"] < (BRAIINS_METRICS_S if c["ok"] else BRAIINS_METRICS_RETRY_S):
        return c
    try:
        c = dict(parse_braiins_metrics(http_text("http://%s:8081/metrics" % ip, timeout=2)), at=now, ok=True)
    except Exception:
        c = {"at": now, "ok": False, "psu_w": None, "psu_v": None}
    braiins_metrics_cache[ip] = c
    return c


def live_power_limit(tuner):
    """The limit the tuner is working to: Braiins' scaled limit when it reports one.

    With the tuner off ("fixed settings") Braiins sends DynamicPowerScaling as the word "Disabled" and
    PowerLimit 0, so anything that isn't a dict counts as no scaled limit, and 0 as no limit.
    """
    dps = tuner.get("DynamicPowerScaling")
    scaled = dps.get("ScaledPowerLimit") if isinstance(dps, dict) else None
    return scaled or tuner.get("PowerLimit") or None


def poll_braiins(ip):
    summ = cgminer(ip, "summary")["SUMMARY"][0]
    pools = cgminer(ip, "pools").get("POOLS", [])
    try:
        tuner = cgminer(ip, "tunerstatus")["TUNERSTATUS"][0]
    except Exception:
        tuner = {}
    try:
        temps = cgminer(ip, "temps").get("TEMPS", [])
    except Exception:
        temps = []
    try:
        fans = cgminer(ip, "fans").get("FANS", [])
    except Exception:
        fans = []
    active = next((p for p in pools if p.get("Stratum Active")), None)
    lowest_prio = min((p.get("Priority", 0) for p in pools), default=0)
    host, port, user = "", "", ""
    if active:
        hp = active.get("URL", "").replace("stratum+tcp://", "").rsplit(":", 1)
        host, port = hp[0], (hp[1] if len(hp) > 1 else "")
        user = active.get("User", "")
    fan_pcts = [f.get("Speed") for f in fans if f.get("Speed") is not None]
    met = braiins_metrics(ip)
    estimate = tuner.get("ApproximateMinerPowerConsumption")
    measured = met.get("psu_w") if (met.get("psu_w") or 0) > 0 else None  # only some PSUs report it
    return {
        "kind": "braiins",
        "name": user.split(".", 1)[1] if "." in user else ip,
        "model": "Braiins OS",
        "ths_now": (summ.get("MHS 5s") or 0) / 1e6,
        "ths": (summ.get("MHS 1m") or 0) / 1e6,
        "ths_long": (summ.get("MHS 15m") or 0) / 1e6,
        "expected_ths": None,
        "temp": max((t.get("Chip") or 0 for t in temps), default=None),
        "temp2": max((t.get("Board") or 0 for t in temps), default=None),
        "power": measured or estimate,
        "power_source": "psu" if measured else "estimate" if estimate else None,
        "power_estimate": estimate,
        "psu_v": met.get("psu_v"),
        "power_limit": live_power_limit(tuner),
        "fan": sum(fan_pcts) / len(fan_pcts) if fan_pcts else None,
        "best": as_num(summ.get("Best Share")),
        "best_session": None,
        "accepted": summ.get("Accepted"),
        "rejected": summ.get("Rejected"),
        "hw_errors": summ.get("Hardware Errors"),
        "height": None,
        "uptime": summ.get("Elapsed"),
        "pool": pool_name(host, port),
        "on_fallback": bool(active) and active.get("Priority", 0) != lowest_prio,
        "last_share": active.get("Last Share Time") if active and isinstance(active.get("Last Share Time"), (int, float)) else None,
        "block_found": (summ.get("Found Blocks") or 0) > 0,
        "pools": [{"url": p.get("URL"), "status": p.get("Status"),
                   "active": bool(p.get("Stratum Active")), "priority": p.get("Priority")}
                  for p in pools],
    }


def active_pool(pools, guess=False):
    """The pool a CGMiner-style miner is mining on. MARA firmware never sets "Stratum Active", so with
    guess=True the first pool that's up, in priority order, stands in for it."""
    act = next((p for p in pools if p.get("Stratum Active")), None)
    if act or not guess:
        return act
    alive = sorted((p for p in pools if p.get("Status") == "Alive"), key=lambda p: p.get("Priority", 0))
    return alive[0] if alive else None


def hottest(stats, prefix):
    """The highest reading in MARA's "min-max" temperature strings (temp_chip1 = "49-58", ...)."""
    vals = [int(x) for k, v in stats.items() if re.fullmatch(prefix + r"\d", k)
            for x in re.findall(r"\d+", str(v)) if int(x) > 0]
    return max(vals) if vals else None


def finite(v):
    """A plain number from a miner's JSON, None for anything else."""
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


def fan_rpms(*speeds):
    """The speed of each fan as a list (0 = not turning, or nothing plugged in there), None when none is reported."""
    ok = [v if isinstance(v, (int, float)) and not isinstance(v, bool) else None for v in speeds]
    return [v or 0 for v in ok] if any(v is not None for v in ok) else None


def mara_web(ip):
    """What MARA firmware tells only on its web pages, which need no login for reading: the watts, the fans and each
    hashboard. A page that can't be read, or looks different, just leaves its values out."""
    out = {"power": None, "power_source": None, "fan": None, "fan_rpms": None, "boards": None}
    try:
        brief = http_json("http://%s/kaonsu/v1/brief" % ip, timeout=2)
        watts = finite(brief.get("power_consumption_estimated"))
        if watts and watts > 0:
            out["power"] = watts
            out["power_source"] = "psu" if str(brief.get("power_source")).upper() == "PSU" else "estimate"
    except Exception:
        return out  # older firmware or no answer: don't wait for the other two
    try:
        fans = http_json("http://%s/kaonsu/v1/fans" % ip, timeout=2)
        out["fan"] = finite(fans.get("percent"))
        out["fan_rpms"] = fan_rpms(*(f.get("current_speed") for f in fans["fans"]))
    except Exception:
        pass
    try:
        boards = []
        for b in http_json("http://%s/kaonsu/v1/hashboards" % ip, timeout=2)["hashboards"]:
            ghs = finite(b.get("hashrate_realtime_10m"))
            boards.append({"n": str(b.get("index")), "ths": ghs / 1000 if ghs is not None else None,
                           "mhz": finite(b.get("frequency_average")), "power": finite(b.get("power_consumption_estimated")),
                           "errors": finite(b.get("hardware_error_count")), "chips": finite(b.get("asic_num")),
                           "chips_ideal": finite(b.get("asic_num_ideal"))})
        out["boards"] = boards or None
    except Exception:
        pass
    return out


def poll_mara(ip):
    """MARA firmware (MaraFW, e.g. on a MARA control board): CGMiner-style API with hashrates in GH/s; the watts,
    fans and hashboards come from its web pages. Read-only, like the others."""
    summary = cgminer(ip, "summary")
    if "kaonsu" not in str((summary.get("STATUS") or [{}])[0].get("Description", "")):
        raise ValueError("not MARA firmware")
    summ = summary["SUMMARY"][0]
    stats = cgminer(ip, "stats").get("STATS", [])
    info, st = (stats + [{}, {}])[0], (stats + [{}, {}])[1]
    pools = cgminer(ip, "pools").get("POOLS", [])
    active = active_pool(pools, guess=True)
    lowest_prio = min((p.get("Priority", 0) for p in pools), default=0)
    host, port, user = "", "", ""
    if active:
        hp = active.get("URL", "").replace("stratum+tcp://", "").rsplit(":", 1)
        host, port = hp[0], (hp[1] if len(hp) > 1 else "")
        user = active.get("User", "")
    web = mara_web(ip)
    rejected = [p["Rejected"] for p in pools if isinstance(p.get("Rejected"), int)]
    return {
        "kind": "mara",
        "name": user.split(".", 1)[1] if "." in user else ip,
        "model": "MARA · " + str(info.get("Model") or "firmware"),
        "ths_now": (summ.get("GHS 5s") or 0) / 1000,
        "ths": (summ.get("GHS 5s") or 0) / 1000,
        "ths_long": (summ.get("GHS 30m") or summ.get("GHS av") or 0) / 1000,
        "expected_ths": None,
        "temp": hottest(st, "temp_chip"),
        "temp2": hottest(st, "temp_pcb"),
        "power": web["power"],
        "power_source": web["power_source"],
        "fan": web["fan"],
        "fan_rpms": web["fan_rpms"],
        "boards": web["boards"],
        "best": as_num(summ.get("Best Share")),
        "best_session": None,
        "accepted": summ.get("Accepted"),
        # the summary's "Rejected" also counts the chips' own errors; the pool list has what the pools really refused
        "rejected": sum(rejected) if rejected else summ.get("Rejected"),
        "hw_errors": summ.get("Hardware Errors"),
        "height": None,
        "uptime": summ.get("Elapsed"),
        "pool": pool_name(host, port),
        "on_fallback": bool(active) and active.get("Priority", 0) != lowest_prio,
        "version": info.get("BMMiner"),
        "pools": [{"url": p.get("URL"), "status": p.get("Status"), "active": p is active,
                   "priority": p.get("Priority")} for p in pools],
    }


def fnum(v):
    """A number from the API, which stock Bitmain firmware sometimes sends as text ("38537.88")."""
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def poll_bitmain(ip):
    """Stock Bitmain firmware (bmminer, e.g. an Antminer S17 Pro): CGMiner API with hashrates in GH/s,
    sometimes as text, and the last share time as text. No power reading. Read-only."""
    version = (cgminer(ip, "version").get("VERSION") or [{}])[0]
    if "BMMiner" not in version or "BOSer" in version or "MaraFW" in str(version.get("BMMiner")):
        raise ValueError("not stock Bitmain firmware")
    summ = cgminer(ip, "summary")["SUMMARY"][0]
    stats = cgminer(ip, "stats").get("STATS", [])
    st = (stats + [{}, {}])[1]
    pools = cgminer(ip, "pools").get("POOLS", [])
    active = active_pool(pools, guess=True)
    lowest_prio = min((p.get("Priority", 0) for p in pools), default=0)
    host, port, user = "", "", ""
    if active:
        hp = active.get("URL", "").replace("stratum+tcp://", "").rsplit(":", 1)
        host, port = hp[0], (hp[1] if len(hp) > 1 else "")
        user = active.get("User", "")
    return {
        "kind": "bitmain",
        "name": user.split(".", 1)[1] if "." in user else ip,
        "model": "Bitmain · " + str(version.get("Type") or "Antminer"),
        "ths_now": fnum(summ.get("GHS 5s")) / 1000,
        "ths": fnum(summ.get("GHS 5s")) / 1000,
        "ths_long": fnum(summ.get("GHS 30m") or summ.get("GHS av")) / 1000,
        "expected_ths": None,
        "temp": hottest(st, "temp_chip"),
        "temp2": hottest(st, "temp_pcb"),
        "power": None,  # stock firmware's API doesn't report it
        "fan": None,
        "best": as_num(summ.get("Best Share")),
        "best_session": None,
        "accepted": summ.get("Accepted"),
        "rejected": summ.get("Rejected"),
        "hw_errors": summ.get("Hardware Errors"),
        "height": None,
        "uptime": summ.get("Elapsed"),
        "pool": pool_name(host, port),
        "on_fallback": bool(active) and active.get("Priority", 0) != lowest_prio,
        "version": version.get("Miner"),
        "pools": [{"url": p.get("URL"), "status": p.get("Status"), "active": p is active,
                   "priority": p.get("Priority")} for p in pools],
    }


def avalon_fields(text):
    """Canaan packs its readings into one string in "estats": 'OTemp[71] TMax[90] Fan1[1220] MPO[133] ...'."""
    return dict(re.findall(r"(\w+)\[([^\]]*)\]", text or ""))


def avalon_num(fields, key, index=0):
    try:
        return float(fields.get(key, "").replace("%", "").split()[index])
    except (ValueError, IndexError):
        return None


AVALON_MODES = {"0": "Low", "1": "Medium", "2": "High"}


def avalon_per_chip(fields, prefix, lo, hi):
    """One reading per chip from 'PVT_T0[ 69  70 ...]' (board 0, then 1, ...), None where it isn't a sane number."""
    keys = sorted((k for k in fields if k.startswith(prefix) and k[len(prefix):].isdigit()), key=lambda k: int(k[len(prefix):]))
    out = []
    for k in keys:
        for x in fields[k].split():
            try:
                v = float(x)
            except ValueError:
                v = None
            out.append(v if v is not None and lo < v < hi else None)
    return out


def poll_avalon(ip):
    """Canaan Avalon (e.g. the Avalon Nano 3S): CGMiner API on port 4028 like Braiins OS, but the
    temperatures, fan and watts are only in the "estats" string. Read-only, like the others."""
    version = (cgminer(ip, "version").get("VERSION") or [{}])[0]
    prod = str(version.get("PROD") or version.get("MODEL") or "")
    if "avalon" not in prod.lower():
        raise ValueError("not a Canaan Avalon")
    summ = cgminer(ip, "summary")["SUMMARY"][0]
    pools = cgminer(ip, "pools").get("POOLS", [])
    try:
        stats = cgminer(ip, "estats").get("STATS", [])
    except Exception:
        stats = []
    mm = next((v for st in stats for k, v in st.items() if k.startswith("MM ID") and isinstance(v, str)), "")
    f = avalon_fields(mm)
    chip_temps = [float(x) for k, v in f.items() if k.startswith("PVT_T") for x in v.split() if x.lstrip("-").isdigit()]
    chip_temps = [t for t in chip_temps if -40 < t < 150]
    chip_t = avalon_per_chip(f, "PVT_T", -40, 150)   # each chip in order, None where unreadable
    chip_mv = avalon_per_chip(f, "PVT_V", 0, 2000)
    outlet = avalon_num(f, "OTemp")
    power = avalon_num(f, "MPO") or (avalon_num(f, "PS", -1) if f.get("PS") else None)
    active = active_pool(pools)
    lowest_prio = min((p.get("Priority", 0) for p in pools), default=0)
    host, port, user = "", "", ""
    if active:
        hp = active.get("URL", "").replace("stratum+tcp://", "").rsplit(":", 1)
        host, port = hp[0], (hp[1] if len(hp) > 1 else "")
        user = active.get("User", "")
    fan_now = avalon_num(f, "FanR")
    avg_temp = avalon_num(f, "TAvg") or (sum(chip_temps) / len(chip_temps) if chip_temps else None)
    avalon_fan_control(ip, avg_temp, fan_now)
    return {
        "kind": "avalon",
        "name": user.split(".", 1)[1] if "." in user else ip,
        "model": prod.replace("Nano3s", "Nano 3S"),
        "ths_now": (summ.get("MHS 5s") or 0) / 1e6,
        "ths": (summ.get("MHS 1m") or 0) / 1e6,
        "ths_long": (summ.get("MHS 15m") or summ.get("MHS av") or 0) / 1e6,
        "expected_ths": None,
        "temp": avalon_num(f, "TAvg") or (sum(chip_temps) / len(chip_temps) if chip_temps else None),  # what it regulates
        "temp_max": max(chip_temps) if chip_temps else avalon_num(f, "TMax"),
        "temp2": outlet if outlet is not None and outlet > -100 else None,
        "temp_target": avalon_num(f, "TarT"),
        "power": power if power and power > 0 else None,
        "power_source": "miner" if power else None,
        "fan": avalon_num(f, "FanR"),
        "fan_rpm": avalon_num(f, "Fan1"),
        "mode": AVALON_MODES.get(f.get("WORKMODE", "")),
        "best": as_num(summ.get("Best Share")),
        "best_session": None,
        "accepted": summ.get("Accepted"),
        "rejected": summ.get("Rejected"),
        "hw_errors": summ.get("Hardware Errors"),
        "height": None,
        "uptime": summ.get("Elapsed"),
        "pool": pool_name(host, port),
        "on_fallback": bool(active) and active.get("Priority", 0) != lowest_prio,
        "last_share": active.get("Last Share Time") if active and isinstance(active.get("Last Share Time"), (int, float)) else None,
        "block_found": (summ.get("Found Blocks") or 0) > 0,
        "version": version.get("LVERSION"),
        "pools": [{"url": p.get("URL"), "status": p.get("Status"),
                   "active": p is active, "priority": p.get("Priority")} for p in pools],
        "mode_num": int(f["WORKMODE"]) if f.get("WORKMODE", "").isdigit() else None,
        "fan_setting": (CFG.get("avalon_fan") or {}).get(ip),      # fixed %, or None
        "fan_target": (CFG.get("avalon_target") or {}).get(ip),    # held chip °C, or None (None + None = auto)
        "chips": [{"t": t, "mv": chip_mv[i] if i < len(chip_mv) else None} for i, t in enumerate(chip_t)] or None,
    }


AVALON_FAN_MIN = 15    # the Nano 3S's own lowest fan speed
AVALON_STEP_S = 60     # the fan is changed at most once a minute: the chips need time to follow
AVALON_HOT_C = 85      # holding a temperature: at this chip average the fan goes straight to 100 %
AVALON_TARGET_RANGE = (60, 85)
avalon_ctl = {}        # ip -> {"pct": the fan % the dashboard last asked for, "at": when}


def avalon_cmd(ip, key, value, timeout=4):
    """Change one Avalon setting through its CGMiner API ("ascset"). Returns (ok, the miner's message)."""
    with socket.create_connection((ip, 4028), timeout=timeout) as s:
        s.sendall(json.dumps({"command": "ascset", "parameter": "0,%s,%s" % (key, value)}).encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    text = data.decode("utf-8", "replace").strip("\x00 \n")
    try:
        st = (json.loads(text).get("STATUS") or [{}])[0]
        return st.get("STATUS") == "S", str(st.get("Msg") or text[:120])
    except (ValueError, AttributeError, IndexError, TypeError):
        return "STATUS=S" in text, text[:120]


def avalon_fan_control(ip, temp, fan_now, now=None):
    """Keeps a dashboard fan choice in force (called on every poll of the miner).
    Fixed %: sent again when the fan runs slower than asked, e.g. after the miner restarted on its own auto fan.
    Hold °C: once a minute, 5 % more fan when the chip average is over the target (10 % when over by more than
    4 °C, 100 % at 85 °C), 5-10 % less when under it, never below the miner's 15 % minimum. A fan the miner sped
    up itself (faster than asked) is left alone. Returns the % it sent, or None."""
    now = time.time() if now is None else now
    fixed = (CFG.get("avalon_fan") or {}).get(ip)
    target = (CFG.get("avalon_target") or {}).get(ip)
    if not fixed and not target:
        avalon_ctl.pop(ip, None)
        return None
    c = avalon_ctl.setdefault(ip, {"pct": int(fixed or fan_now or 30), "at": 0})
    if c.get("paused_until", 0) > now:
        return None
    # Someone else (another dashboard, the miner's own app) set a different fan since this dashboard's last change.
    # Twice within 15 minutes: step back for 20-40 minutes instead of fighting over it.
    if (c["at"] and fan_now is not None and now - c["at"] >= 20 and abs(fan_now - c["pct"]) >= 5
            and (temp is None or temp < AVALON_HOT_C - 3) and fan_now != c.get("seen_other")):
        c["seen_other"] = fan_now
        c["others"] = [x for x in c.get("others", []) if now - x < 900] + [now]
        if len(c["others"]) >= 2:
            c["paused_until"], c["others"] = now + random.uniform(1200, 2400), []
            print("Avalon %s: the fan keeps being changed from elsewhere (now %s%%, this dashboard set %s%%): pausing "
                  "this dashboard's fan control for %d min" % (ip, int(fan_now), c["pct"], (c["paused_until"] - now) // 60),
                  flush=True)
            return None
    if now - c["at"] < AVALON_STEP_S:
        return None
    pct = c["pct"]
    if fixed:
        pct = int(fixed)
    elif temp is not None:
        err = temp - target
        if temp >= AVALON_HOT_C:
            pct = 100
        elif err > 1.5:
            pct += 5 if err <= 4 else 10
        elif err < -1.5:
            pct -= 5 if err >= -4 else 10
        pct = max(AVALON_FAN_MIN, min(100, pct))
    slow = fan_now is not None and fan_now < pct - 2
    if pct == c["pct"] and not slow and c["at"]:
        return None
    c["at"] = now
    try:
        ok, msg = avalon_cmd(ip, "fan-spd", pct)
    except OSError as e:
        print("Avalon %s: could not set the fan: %s" % (ip, e), flush=True)
        return None
    if ok:
        c["pct"] = pct
    print("Avalon %s: fan %s%% -> %d%% (%s%s): %s" % (ip, "?" if fan_now is None else int(fan_now), pct,
          "fixed" if fixed else "holding %s °C, chips %s °C" % (target, temp), ", it had slowed" if slow else "", msg), flush=True)
    return pct if ok else None


def set_avalon(data, send=None):
    """Fan (auto, a fixed 15-100 %, or a chip temperature to hold) and work mode (0 Low, 1 Medium, 2 High) of an
    Avalon miner the dashboard already reads. The fan choice is saved and kept in force by avalon_fan_control."""
    send = send or avalon_cmd
    ip = str(data.get("ip") or "").strip()
    if not lan_ipv4(ip):
        return 400, {"error": "unknown miner address"}
    with lock:
        kind = kind_cache.get(ip)
    if kind != "avalon":
        return 400, {"error": "%s isn't an Avalon miner the dashboard reads" % ip}
    done = {}
    try:
        if "fan" in data or "target" in data:
            fixed = target = None
            if "target" in data:
                try:
                    target = int(data["target"])
                except (TypeError, ValueError):
                    target = -1
                if not AVALON_TARGET_RANGE[0] <= target <= AVALON_TARGET_RANGE[1]:
                    return 400, {"error": "the temperature to hold must be %d to %d °C" % AVALON_TARGET_RANGE}
            elif data["fan"] not in ("auto", None, -1, "-1"):
                try:
                    fixed = int(data["fan"])
                except (TypeError, ValueError):
                    return 400, {"error": "the fan speed must be a number or auto"}
                if not AVALON_FAN_MIN <= fixed <= 100:
                    return 400, {"error": "the fan speed must be %d to 100%%" % AVALON_FAN_MIN}
            if target is None:  # auto or fixed: tell the miner now (holding a temperature starts on the next poll)
                ok, msg = send(ip, "fan-spd", -1 if fixed is None else fixed)
                if not ok:
                    return 502, {"error": "the miner refused the fan speed: %s" % msg}
            with lock:
                fans = {k: v for k, v in (CFG.get("avalon_fan") or {}).items() if k != ip}
                targets = {k: v for k, v in (CFG.get("avalon_target") or {}).items() if k != ip}
                if fixed is not None:
                    fans[ip] = fixed
                if target is not None:
                    targets[ip] = target
            save_config({"avalon_fan": fans, "avalon_target": targets})
            with lock:
                CFG["avalon_fan"], CFG["avalon_target"] = fans, targets
                avalon_ctl.pop(ip, None)
                if fixed is not None:
                    avalon_ctl[ip] = {"pct": fixed, "at": time.time()}
            done["fan"] = ("hold %d °C" % target) if target is not None else fixed if fixed is not None else "auto"
        if "mode" in data:
            try:
                mode = int(data["mode"])
            except (TypeError, ValueError):
                mode = -1
            if mode not in (0, 1, 2):
                return 400, {"error": "the work mode must be 0 (Low), 1 (Medium) or 2 (High)"}
            ok, msg = send(ip, "workmode", "set,%d" % mode)
            if not ok:
                return 502, {"error": "the miner refused the work mode: %s" % msg}
            done["mode"] = AVALON_MODES[str(mode)]
    except OSError as e:
        return 502, {"error": "no answer from the miner at %s: %s" % (ip, e)}
    if not done:
        return 400, {"error": "nothing to change"}
    print("Avalon %s set from the dashboard: %s" % (ip, done), flush=True)
    return 200, {"ok": True, **done}


thor_cache = {}  # ip -> device info, uptime and recent hashrate samples (info and uptime are read once a minute)


def poll_thor(ip):
    """Hammer Miner Thor (Thor OS, e.g. the Thor X1 with a BM1373): read-only, like the Bitaxe poll."""
    s = http_json("http://%s/v2/miner/status" % ip)["data"]
    t = time.time()
    c = thor_cache.setdefault(ip, {"at": 0, "samples": collections.deque(maxlen=200)})
    if t - c["at"] > 60:
        c["info"] = http_json("http://%s/v2/device/info" % ip).get("data") or {}
        c["dev"] = http_json("http://%s/v2/device/status" % ip).get("data") or {}
        c["at"] = t
    info, dev = c["info"], c["dev"]
    hr = (s.get("current_hashrate") or 0) / 1e12
    c["samples"].append((t, hr))

    def avg(seconds):
        xs = [h for at, h in c["samples"] if t - at <= seconds]
        return sum(xs) / len(xs) if xs else hr

    chips = s.get("chips") or []
    chip_temps = [ch["temperature"] for ch in chips if ch.get("temperature") is not None]
    user = s.get("pool_worker") or ""
    up = dev.get("uptime_seconds")
    return {
        "kind": "thor",
        "name": user.split(".", 1)[1] if "." in user else ip,
        "model": "Hammer " + str(info.get("device_model") or "Thor").title(),
        "ths_now": hr,
        "ths": avg(60),
        "ths_long": avg(600),
        "expected_ths": None,
        "temp": max(chip_temps) if chip_temps else s.get("temp_board"),
        "temp2": s.get("temp_vcore"),
        "power": s.get("power_consumption"),
        "fan": s.get("fan_target_speed"),
        "best": as_num(s.get("bestDiff")),
        "best_session": as_num(s.get("bestSessionDiff")),
        "accepted": s.get("shares_accepted"),
        "rejected": s.get("shares_rejected"),
        "hw_errors": sum(ch.get("hardware_errors") or 0 for ch in chips) if chips else None,
        "height": None,
        "uptime": up + int(t - c["at"]) if up is not None else None,
        "pool": pool_name(s.get("pool_url"), s.get("pool_port")),
        "on_fallback": bool(s.get("isUsingFallbackStratum")),
        "version": info.get("firmware_version"),
        "wifi_rssi": dev.get("wifi_rssi"),
        "asic": info.get("chip_type"),
        "frequency": s.get("frequency"),
        "core_mv": (s.get("coreVoltage") or 0) * 10 or None,
    }


FORGE_PORT = 8081  # a Braiins Forge's metrics page: plain text, no login (its web page and API on port 80 need one)
BM1370_CORES = 2040
forge_cache = {}  # ip -> recent hashrate samples, shares sent per pool at the last poll, and the pool in use


def parse_metrics(text):
    """Prometheus text ("name{label="x"} value time") -> [(name, labels, value)]."""
    out = []
    for m in re.finditer(r"^([a-z_]+)(?:\{([^}]*)\})? (-?[0-9.]+)(?: \d+)?$", text, re.M):
        try:
            out.append((m.group(1), dict(re.findall(r'(\w+)="([^"]*)"', m.group(2) or "")), float(m.group(3))))
        except ValueError:
            pass
    return out


def poll_forge(ip):
    """Braiins Forge Axe (4 x BM1370, wired): its open metrics page, read-only, no login. The page has no worker
    name and no pool address, so those come from this pool's own list of connected miners."""
    rows = parse_metrics(http_text("http://%s:%d/metrics" % (ip, FORGE_PORT)))

    def vals(name, **labels):
        return [v for n, l, v in rows if n == name and all(l.get(k) == x for k, x in labels.items())]

    def one(name, **labels):
        return next(iter(vals(name, **labels)), None)

    # Braiins OS has a page like this too, and it answers before the rest of a restarting miner does: only the Forge
    # gives its miner_state as one row per state
    if one("chips_expected") is None or not any(n == "miner_state" and "state" in l for n, l, v in rows):
        raise ValueError("not a Braiins Forge")
    t = time.time()
    c = forge_cache.setdefault(ip, {"samples": collections.deque(maxlen=200), "sent": {}, "active": None})
    hr = sum(vals("hashrate_hps")) / 1e12
    c["samples"].append((t, hr))

    def avg(seconds):
        xs = [h for at, h in c["samples"] if t - at <= seconds]
        return sum(xs) / len(xs)

    # the pool in use is the one whose shares go up (at first: the one with the most)
    sent = {l["pool"]: v for n, l, v in rows if n == "pool_submits" and l.get("type") == "accepted" and "pool" in l}
    grew = [p for p, v in sent.items() if c["sent"] and v > c["sent"].get(p, 0)]
    if grew:
        c["active"] = max(grew, key=lambda p: sent[p] - c["sent"].get(p, 0))
    elif c["active"] is None and any(sent.values()):
        c["active"] = max(sent, key=sent.get)
    c["sent"] = sent
    with lock:
        w = next((x for x in S["solo45"].get("workers") or [] if x.get("ip") == ip), None)
        name = (w or {}).get("name") or (S["miners"].get(ip) or {}).get("name") or ip
    freq, chips = one("frequency_hertz"), one("chips_expected")
    chip_temps = [v for v in vals("chip_temperature_celsius") if -40 < v < 150]
    app = next((l for n, l, v in rows if n == "application_version_details"), {})
    built, release = app.get("built") or "", app.get("release") or ""
    # newer firmware (after v20261130) calls the power from the wall "wall" instead of "input"
    watts = next((w for w in (one("psu_power_watts", type=x) for x in ("wall", "input")) if w is not None), None)
    mv = one("psu_voltage_volts", type="psu")
    return {
        "kind": "forge",
        "name": name,
        "model": "Braiins Forge Axe" if chips == 4 else "Braiins Forge",
        "ths_now": hr,
        "ths": avg(60),
        "ths_long": avg(600),
        "expected_ths": chips * BM1370_CORES * freq / 1e12 if freq else None,
        "temp": max(chip_temps) if chip_temps else None,
        "temp2": one("psu_temperature_celsius"),
        "power": watts,
        "fan": one("fan_speed_control"),
        "fan_rpm": max(vals("fan_rpm"), default=None),
        "fan_rpms": fan_rpms(*vals("fan_rpm")),
        "best": (w or {}).get("best_ever") or (w or {}).get("best") or None,
        "best_session": None,
        "accepted": int(sum(sent.values())),
        "rejected": int(sum(vals("pool_submits", type="rejected"))),
        "hw_errors": None,
        "height": None,
        "uptime": one("uptime_seconds"),
        "pool": APP_NAME if w else "Pool %d" % (int(c["active"]) + 1) if c["active"] else "?",
        "on_fallback": c["active"] not in (None, "0"),
        "version": "v20" + built[:6] if len(built) >= 6 else release[:40] or None,
        "asic": "BM1370",
        "frequency": freq / 1e6 if freq else None,
        "core_mv": mv * 1000 if mv else None,
    }


POLLERS = {"bitaxe": poll_bitaxe, "mara": poll_mara, "bitmain": poll_bitmain, "avalon": poll_avalon,
           "braiins": poll_braiins, "thor": poll_thor, "forge": poll_forge}  # MARA, stock Bitmain and Avalon before Braiins: their APIs look alike


def unreachable(e):
    """The miner didn't answer at all (offline), as opposed to answering in another miner's language."""
    r = getattr(e, "reason", e)
    return isinstance(r, TimeoutError) or getattr(r, "errno", None) in (101, 113)  # network / host unreachable


kind_cache = {}
STALE_MINER_S = 86400  # a miner that hasn't answered for this long, and isn't connected, leaves the table


def poll_one(ip):
    cached = kind_cache.get(ip)
    order = ([cached] if cached else []) + [k for k in POLLERS if k != cached]
    last_err = None
    for kind in order:
        try:
            r = POLLERS[kind](ip)
            kind_cache[ip] = kind
            return r
        except Exception as e:
            last_err = e
            if unreachable(e):  # an offline miner: trying the other kinds would only hold up the poll
                break
    raise last_err


def miner_ips():
    with lock:
        solo_ips = {w["ip"] for w in S["solo45"].get("workers") or []}
        now = time.time()
        for ip in [ip for ip, m in S["miners"].items() if ip not in solo_ips and ip not in S["ck_workers"]
                   and ip not in CFG["miners"] and now - (m.get("last_ok") or m.get("first_seen") or now) > STALE_MINER_S]:
            del S["miners"][ip]  # gone for a day and not connected: e.g. a miner's old address
            kind_cache.pop(ip, None)
        ips = set(S["ck_workers"]) | set(CFG["miners"]) | set(S["miners"]) | solo_ips
    return sorted(ips - set(CFG["ignore"]), key=lambda s: tuple(int(x) for x in s.split(".")))


session_best = {}  # ip -> the miner's own "best since restart" at the last poll
last_polled = {}   # ip -> time of the last successful poll


def archive_day():
    """Save the finished day's best shares to the history (call with lock held)."""
    if not S["daily"].get("miners"):
        return
    bt = best_today()
    entry = {"date": bt["date"], "best": bt["fleet"]["best"], "name": bt["fleet"]["name"], "at": bt["fleet"]["at"],
             "typical": bt["fleet"]["typical"], "tag": bt["fleet"]["tag"],
             "miners": {m["name"]: m["best"] for m in bt["miners"] if m["best"]}}
    S["best_history"] = [h for h in S["best_history"] if h["date"] != entry["date"]] + [entry]
    del S["best_history"][:-60]
    try:
        save_json(BEST_HISTORY_PATH, S["best_history"])
    except OSError:
        pass


def track_daily_best(ip, result, t):
    """Keep each miner's best share of the day, and the hashes it did today (call with lock held).

    Miners only report their best since they restarted, so a new best of the day is
    recorded when that number goes up while we're watching. For miners on Solo45 the
    live share feed (solo45_loop) gives the exact value, even below that old record.
    """
    today = local_now().strftime("%Y-%m-%d")
    if S["daily"].get("date") != today:
        archive_day()
        S["daily"] = {"date": today, "since": t, "miners": {}}  # bests and hashes both count from "since"
    if result.get("other_coin"):  # shares on another coin's pool aren't Bitcoin shares: they don't count here
        last_polled[ip] = t
        b = result.get("best_session") if result.get("kind") in ("bitaxe", "thor") else result.get("best")
        if b is not None:
            session_best[ip] = b  # so its old-coin record isn't taken for a new Bitcoin best when it comes back
        return
    d = S["daily"]["miners"].setdefault(result["name"], {"best": 0, "at": None, "hashes": 0.0})
    dt = min(t - last_polled.get(ip, t), 15)  # a gap (miner offline, dashboard restart) counts as 15 s at most
    d["hashes"] += (result.get("ths") or 0) * 1e12 * dt
    last_polled[ip] = t
    if result.get("kind") == "forge":  # its best comes from this pool, not from the miner: the share feed has those shares
        session_best.pop(ip, None)
        return
    best = result.get("best_session") if result.get("kind") in ("bitaxe", "thor") else result.get("best")
    if best is None:
        return
    prev = session_best.get(ip)
    if prev is not None and best > prev and best > d["best"]:
        d["best"], d["at"] = best, t
    session_best[ip] = best  # also resets our baseline when the miner restarts


error_counts = {}  # ip -> deque of (time, the ASIC's running error count), last 15 minutes
ERRORS_WARMUP_S = 300  # a Bitaxe's chip errors in its first 5 minutes are its start-up burst, not its real rate
ERRORS_JUMP = 200  # the first climb of a fresh count by more than this, within a minute, is the counter coming back
ERRORS_LOW_S = 60  # a count below its peak for this long (no restart) is a real counter reset, not a glitch
ERRORS_STALE_S = 120  # an error rate whose newest reading is older than this is no longer shown
error_uptime = {}  # ip -> the miner's uptime at its last reading (a restart makes it go down)
error_peak = {}  # ip -> the highest count in the current window (the counter only goes up between restarts)
error_low_since = {}  # ip -> when the count first read below its peak
error_fresh = {}  # ip -> True while the window has just (re)started and its count hasn't climbed yet


def error_rate(hist, t):
    """Chip errors per minute over the window (oldest readings past 15 minutes dropped), or None under 2 minutes."""
    while hist and hist[0][0] < t - 900:
        hist.popleft()
    span = hist[-1][0] - hist[0][0] if hist else 0
    return round((hist[-1][1] - hist[0][1]) / span * 60, 1) if span >= 120 else None


def restart_errors(ip):
    """Start a miner's error window over (lock held)."""
    error_counts.setdefault(ip, collections.deque()).clear()
    error_peak.pop(ip, None)
    error_low_since.pop(ip, None)
    error_fresh[ip] = True


def track_error_rate(ip, result, t):
    """Chip errors per minute over the last ~15 minutes, from the counter the Bitaxe reports (lock held). The
    counter runs since the miner started, so its total says little; how fast it climbs is what matters.

    Left out on purpose: the first 5 minutes after a start (the chips' start-up burst), readings below the count
    already reached without a restart (AxeOS can briefly report a zeroed or partial count while it reconnects to
    its pool; only if it stays low for a minute is it a real reset), and the first big climb of a freshly started
    count (the counter coming back to its real total after such a glitch)."""
    hist = error_counts.setdefault(ip, collections.deque())
    up, last_up = result.get("uptime"), error_uptime.get(ip)
    if up is not None:
        error_uptime[ip] = up
    if up is not None and ((last_up is not None and up < last_up) or up < ERRORS_WARMUP_S):
        restart_errors(ip)  # restarted, or still starting: the chips often throw a burst of errors while they ramp up
        result["errors_per_min"] = None
        return
    count = result.get("asic_errors")
    if count is None:  # no complete per-chip counters in this reading
        if not hist or t - hist[-1][0] > ERRORS_STALE_S:
            result["errors_per_min"] = None  # don't keep showing an old rate
        return
    peak = error_peak.get(ip)
    if peak is not None and count < peak:
        since = error_low_since.setdefault(ip, t)
        if t - since < ERRORS_LOW_S:
            result["errors_per_min"] = error_rate(hist, t)  # a glitch: skip this reading
            return
        restart_errors(ip)  # still low after a minute: the counter really was reset
        peak = None
    error_low_since.pop(ip, None)
    if not hist:
        error_fresh[ip] = True
    elif count > hist[-1][1]:
        if error_fresh.get(ip) and count - hist[-1][1] > ERRORS_JUMP and t - hist[-1][0] < 60:
            hist.clear()  # far more than a chip makes in seconds: the counter coming back, so count from here
        error_fresh[ip] = False
    hist.append((t, count))
    error_peak[ip] = count if peak is None or count > peak else peak
    result["errors_per_min"] = error_rate(hist, t)

DOMAIN_DEAD_S = 600  # a chip domain at 0 for 10 minutes while the others hash has stopped (it stays so until a restart)
domain_zero_since = {}  # ip -> {domain index: when it first read 0}


REJ_WINDOW_S = 3600     # reject rate over the last hour...
REJ_MIN_SPAN_S = 900    # ...once at least 15 minutes of counts are in
REJ_MIN_SHARES = 50     # and enough shares that one or two rejects don't read as a high rate
REJ_SAMPLE_S = 60       # one sample a minute is plenty
REJ_WARN = 0.02         # over 2% rejected: something is wrong (stale work, a bad pool server, a lagging miner)
rej_hist = {}           # ip -> [(time, accepted, rejected)]


def track_rejects(ip, result, t):
    """The share of a miner's results its pool rejected over the last hour, from the miner's own counters, so it
    works whatever pool it is on (lock held). The counters start again when the miner restarts."""
    acc, rej = result.get("accepted"), result.get("rejected")
    ok = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0
    if not ok(acc) or not ok(rej):
        result["rej_rate"] = None
        return
    hist = rej_hist.setdefault(ip, [])
    if hist and (acc < hist[-1][1] or rej < hist[-1][2]):
        hist.clear()  # restarted: its counts began again
    if not hist or t - hist[-1][0] >= REJ_SAMPLE_S:
        hist.append((t, acc, rej))
    while len(hist) > 1 and hist[1][0] <= t - REJ_WINDOW_S:
        hist.pop(0)  # keep one sample from just before the window, as its starting point
    t0, a0, r0 = hist[0]
    da, dr = acc - a0, rej - r0
    if t - t0 >= REJ_MIN_SPAN_S and da + dr >= REJ_MIN_SHARES:
        result["rej_rate"], result["rej_window_s"] = dr / (da + dr), int(min(t - t0, REJ_WINDOW_S))
    else:
        result["rej_rate"] = None


def track_domains(ip, result, t):
    """Count a Bitaxe's chip domains that have stopped hashing (lock held). At the edge of stability a domain can
    stop and stay stopped until the miner restarts, costing a quarter of its hashrate per domain."""
    doms, up = result.get("domains"), result.get("uptime") or 0
    zero = domain_zero_since.setdefault(ip, {})
    if not doms or up < ERRORS_WARMUP_S or not any(d > 0 for d in doms):
        zero.clear()  # no data, still starting, or not hashing at all (other checks cover that)
        result["dead_domains"] = 0 if doms else None
        return
    for k, v in enumerate(doms):
        if v > 0:
            zero.pop(k, None)
        else:
            zero.setdefault(k, t)
    result["dead_domains"] = sum(1 for since in zero.values() if t - since >= DOMAIN_DEAD_S)


def as_floor_map(floors):
    """{name: {"<freq>": floor}}; a saved file from v0.1.37 held one floor per miner ({name: floor})."""
    out = {}
    for name, f in (floors or {}).items():
        if isinstance(f, dict) and "mv" in f:
            f = {str(f.get("freq")): f}
        if isinstance(f, dict):
            out[str(name)[:64]] = {str(k): v for k, v in f.items() if isinstance(v, dict)}
    return out


volt_floors = as_floor_map(load_json(VOLT_PATH, {}))  # name -> {"<freq>": {"mv", "freq", "why": "auto"/"marked", "at"}}


def floor_for(name, freq):
    """The voltage floor in effect at this frequency: the highest one saved at this frequency or below
    (a faster chip needs at least as much voltage as a slower one did)."""
    if freq is None:
        return None
    fits = [f for f in (volt_floors.get(name) or {}).values() if f.get("freq") is not None and f["freq"] <= freq]
    return max(fits, key=lambda f: (f["mv"], f["freq"])) if fits else None
volt_seen = {}  # ip -> {"name", "freq", "mv", "err"}: the current setting and its latest error rate
volt_watch = {}  # ip -> a voltage drop being judged: {"freq", "from_mv", "to_mv", "since", "err_before"}
VOLT_WATCH_S = 900  # judge once the 15-minute error window holds only the new setting
VOLT_WATCH_MAX_S = 3600  # no jump within an hour: the lower voltage is fine


def track_volt_floor(ip, result, t):
    """Learn each Bitaxe's voltage floor (lock held). When the core voltage is lowered at the same frequency and
    the chip's error rate then jumps (3 times the old rate and at least 5 more a minute), the previous voltage
    becomes the floor for that frequency, and the tuning report stops suggesting anything lower."""
    if result.get("kind") != "bitaxe":
        return
    name, freq, mv, err = result.get("name"), result.get("frequency"), result.get("core_mv"), result.get("errors_per_min")
    if name and freq is not None and mv is not None:
        prev = volt_seen.get(ip)
        if prev and prev["name"] == name and (freq, mv) != (prev["freq"], prev["mv"]):
            if freq == prev["freq"] and mv < prev["mv"] and prev["err"] is not None:
                volt_watch[ip] = {"freq": freq, "from_mv": prev["mv"], "to_mv": mv, "since": t, "err_before": prev["err"]}
            else:
                volt_watch.pop(ip, None)
            prev = None
        if prev is None or prev["name"] != name:
            volt_seen[ip] = prev = {"name": name, "freq": freq, "mv": mv, "err": None}
        w = volt_watch.get(ip)
        if w and t - w["since"] >= VOLT_WATCH_S and err is not None:
            if err >= 3 * w["err_before"] and err - w["err_before"] >= 5:
                at_freq = volt_floors.setdefault(name, {})
                old = at_freq.get(str(int(freq)))
                if not old or old["mv"] < w["from_mv"]:  # never lower a floor already known for this frequency
                    at_freq[str(int(freq))] = {"mv": int(w["from_mv"]), "freq": int(freq), "why": "auto", "at": int(t),
                                               "tried_mv": int(mv), "err_before": w["err_before"], "err_after": err}
                    save_json(VOLT_PATH, volt_floors)
                print("%s: chip errors went from %g to %g a minute after %d -> %d mV at %d MHz; %d mV is now its floor"
                      % (name, w["err_before"], err, w["from_mv"], mv, freq, w["from_mv"]), flush=True)
                volt_watch.pop(ip, None)
            elif t - w["since"] >= VOLT_WATCH_MAX_S:
                volt_watch.pop(ip, None)
        if err is not None:
            prev["err"] = err
    result["volt_floor"] = floor_for(name, freq)


tuning_history = load_json(TUNING_PATH, [])  # [{"name", "at", "from": {freq, mv}, "to": {...}, "before", "after"}]
tune_seen = {}  # ip -> (name, freq, mv): the setting last seen
tune_steady = {}  # ip -> readings on the current setting once settled: the "before" of the next change
TUNE_STEADY_S = 900  # a miner counts as settled 15 minutes after it starts, with an error rate known
TUNE_AFTER_S = 2400  # "after" is read 40 minutes after a change: the pool's own count needs 30 minutes connected
TUNE_KEEP = 300


def tune_readings(m, now):
    """A Bitaxe's readings for the tuning history (lock held): chip/VR temperature, fan, watts, hashrate, chip
    errors a minute and the share of its work Solo45 counted over the last hour."""
    seen = None
    ref = m.get("ths_long") or m.get("ths")
    for w in S["solo45"].get("workers") or []:
        if w.get("name") == m.get("name") and now - w.get("connected", now) > 1800 and ref:
            seen = round(w.get("hashrate_1h", 0) / 1e12 / ref, 3)

    def r(v, n=1):
        return round(v, n) if isinstance(v, (int, float)) else None
    return {"at": int(now), "temp": r(m.get("temp")), "vr": r(m.get("temp2")), "fan": r(m.get("fan"), 0),
            "w": r(m.get("power")), "ths": r(ref, 3), "err": m.get("errors_per_min"), "seen": seen}


TUNE_ERR_SPAN_S = 600  # readings need at least 10 minutes of chip-error data behind them
TUNE_WAIT_SEEN_S = 7200  # "after" waits up to 2 hours for the pool's own count of a miner on Solo45


def error_span(ip, now):
    """How many seconds of chip-error readings the miner's current error rate is based on (0 when stale)."""
    hist = error_counts.get(ip)
    if not hist or len(hist) < 2 or now - hist[-1][0] > ERRORS_STALE_S:
        return 0
    return hist[-1][0] - hist[0][0]


def on_solo45(name):
    return any(w.get("name") == name for w in S["solo45"].get("workers") or [])


def track_tuning(ip, m, t):
    """Keep a history of each Bitaxe's frequency/voltage changes (lock held, after the poll's result is in m):
    the settled readings just before a change, and the readings 40 minutes after it if the setting held."""
    if m.get("kind") != "bitaxe":
        return
    name, freq, mv = m.get("name"), m.get("frequency"), m.get("core_mv")
    if not name or freq is None or mv is None:
        return
    prev, changed = tune_seen.get(ip), False
    tune_seen[ip] = (name, freq, mv)
    if prev and prev[0] == name and (prev[1], prev[2]) != (freq, mv):
        before = tune_steady.pop(ip, None)
        earlier = next((e for e in reversed(tuning_history) if e.get("name") == name), None)
        if (earlier and earlier.get("after") is None and before and before["at"] - earlier["at"] >= TUNE_AFTER_S
                and (earlier["to"]["freq"], earlier["to"]["mv"]) == (prev[1], prev[2])):
            earlier["after"] = before  # changed again before its "after" was taken: the last settled readings
        tuning_history.append({"name": name, "at": int(t), "from": {"freq": prev[1], "mv": prev[2]},
                               "to": {"freq": freq, "mv": mv},
                               "before": before if before and t - before["at"] < 7200 else None, "after": None})
        del tuning_history[:-TUNE_KEEP]
        changed = True
    elif ((m.get("uptime") or 0) >= TUNE_STEADY_S and m.get("errors_per_min") is not None
          and error_span(ip, t) >= TUNE_ERR_SPAN_S):
        tune_steady[ip] = tune_readings(m, t)
    last = next((e for e in reversed(tuning_history) if e.get("name") == name), None)
    if (last and last.get("after") is None and t - last["at"] >= TUNE_AFTER_S and m.get("errors_per_min") is not None
            and error_span(ip, t) >= TUNE_ERR_SPAN_S and (last["to"]["freq"], last["to"]["mv"]) == (freq, mv)):
        after = tune_readings(m, t)
        # on Solo45, wait for its own count of the work (a miner must be connected 30 minutes), up to 2 hours
        if after["seen"] is not None or not on_solo45(name) or t - last["at"] >= TUNE_WAIT_SEEN_S:
            last["after"] = after
            changed = True
    if changed:
        save_json(TUNING_PATH, tuning_history)


def set_volt_floor(data):
    """The tuning report's buttons: mark a Bitaxe's current voltage as its floor at its current frequency, or
    forget the floor in effect (the one at "freq" when the page names it). Floors at other frequencies stay."""
    name, action = str(data.get("name") or "")[:64], data.get("action")
    with lock:
        m = next((m for m in S["miners"].values() if m.get("name") == name and m.get("kind") == "bitaxe"), None)
        if action == "clear":
            freq = data.get("freq")
            if freq is None and m:
                f = floor_for(name, m.get("frequency"))
                freq = f and f["freq"]
            try:
                gone = (volt_floors.get(name) or {}).pop(str(int(freq)), None)
            except (TypeError, ValueError):
                gone = None
            if gone is None:
                return 400, {"error": "no voltage floor is saved for that miner at that frequency"}
            if not volt_floors.get(name):
                volt_floors.pop(name, None)
            note = "%d mV at %d MHz forgotten" % (gone["mv"], gone["freq"])
        elif action == "mark":
            if not m or m.get("core_mv") is None or m.get("frequency") is None:
                return 400, {"error": "that miner isn't reporting its voltage right now"}
            f = {"mv": int(m["core_mv"]), "freq": int(m["frequency"]), "why": "marked", "at": int(time.time())}
            volt_floors.setdefault(name, {})[str(f["freq"])] = f
            note = "%d mV at %d MHz" % (f["mv"], f["freq"])
        else:
            return 400, {"error": "action must be mark or clear"}
        save_json(VOLT_PATH, volt_floors)
        for x in S["miners"].values():
            if x.get("name") == name:
                x["volt_floor"] = floor_for(name, x.get("frequency"))
        floor = floor_for(name, m.get("frequency")) if m else None
    print("%s: voltage floor %s" % (name, note), flush=True)
    return 200, {"ok": True, "name": name, "floor": floor, "floors": sorted((volt_floors.get(name) or {}).values(), key=lambda f: f["freq"])}


def restore_volt_floors(floors):
    """Voltage floors from a backup (one per frequency, or one per miner from v0.1.37); entries that don't look
    right are skipped. Returns how many miners got at least one floor."""
    kept = 0
    with lock:
        for name, per_freq in as_floor_map(floors).items():
            good = 0
            for f in per_freq.values():
                try:
                    mv, freq, at = int(f["mv"]), int(f["freq"]), int(f.get("at") or 0)
                except (TypeError, ValueError, KeyError, AttributeError):
                    continue
                if 800 <= mv <= 1600 and 100 <= freq <= 1500:
                    volt_floors.setdefault(name, {})[str(freq)] = {"mv": mv, "freq": freq, "at": at,
                                                                  "why": "auto" if f.get("why") == "auto" else "marked"}
                    good += 1
            kept += bool(good)
        if kept:
            save_json(VOLT_PATH, volt_floors)
    return kept


CASHADDR = re.compile(r"^(bitcoincash:)?[qp][02-9ac-hj-np-z]{41}$", re.I)


def other_coin(result):
    """Is the miner mining another coin right now (lock held)? A Bitcoin Cash address as its username, or a
    network difficulty far below Bitcoin's (from the job its pool sends; 1 is a placeholder job, not a coin)."""
    user = str(result.get("user") or "").split(".")[0].strip()
    if CASHADDR.match(user):
        return "BCH"
    nd, ref = result.get("netdiff"), S["netdiff"]
    if nd and ref and 1 < nd < ref * 0.05:
        return "another coin"
    return None


def record(ip, result, err):
    t = time.time()
    with lock:
        m = S["miners"].setdefault(ip, {"ip": ip, "fails": 0, "first_seen": t})
        if result:
            result["other_coin"] = other_coin(result)
            track_daily_best(ip, result, t)
            track_error_rate(ip, result, t)
            track_domains(ip, result, t)
            track_rejects(ip, result, t)
            track_volt_floor(ip, result, t)
            m.update(result)
            m["fails"], m["ok"], m["last_ok"], m["error"] = 0, True, t, None
            track_tuning(ip, m, t)
            # A miner reports the difficulty and reward of the chain its own pool mines: on a Bitcoin Cash
            # pool that's BCH's, which made the odds jump about 30,000x. Solo45 reads them from your node,
            # so a miner's numbers are only used while Solo45 isn't answering.
            if not S["solo45"].get("up"):
                if result.get("netdiff"):
                    S["netdiff"] = result["netdiff"]
                if result.get("reward_sats"):
                    S["reward_sats"] = result["reward_sats"]
            tip = S["tip"]
            # A miner reports the height of the block it is working on: tip + 1.
            if tip and tip["live"] and (result.get("height") or 0) > tip["height"]:
                note_switch(tip, ip, now_ms())
        else:
            m["fails"] += 1
            m["error"] = str(err)[:120]
            if m["fails"] >= 2:
                m["ok"] = False
        m["polled"] = t


OFFLINE_RETRY_S = 60  # an offline miner is asked again this often, instead of every poll


def poll_job(ip):
    try:
        record(ip, poll_one(ip), None)
    except Exception as e:
        record(ip, None, e)


def poll_round(pool, inflight, start):
    """Start this round's miner reads and return at once. A slow or offline miner (which can take
    seconds to time out) finishes in the background instead of holding up the others, so the quick
    reads after a new block always start on time. Returns the IPs started."""
    fast = start < fast_poll_until
    ips = miner_ips()
    if fast:  # after a block: only the Bitaxes that haven't shown the new block yet
        with lock:
            done = set((S["tip"] or {}).get("miners") or {})
            names = {ip: (S["miners"].get(ip) or {}).get("name") for ip in ips}
        ips = [ip for ip in ips if kind_cache.get(ip) == "bitaxe" and names.get(ip) not in done]
    else:
        with lock:
            resting = {ip for ip, m in S["miners"].items()
                       if m.get("ok") is False and start - m.get("polled", 0) < OFFLINE_RETRY_S}
        ips = [ip for ip in ips if ip not in resting]
    started = [ip for ip in ips if ip not in inflight or inflight[ip].done()]
    for ip in started:
        inflight[ip] = pool.submit(poll_job, ip)
    return started


def poll_loop():
    pool = ThreadPoolExecutor(max_workers=24)
    inflight = {}  # ip -> the read in progress
    was_fast = False
    last_known_save = time.time()
    while True:
        if time.time() - last_known_save > 300:
            last_known_save = time.time()
            save_known_miners()
        start = time.time()
        fast = start < fast_poll_until
        poll_round(pool, inflight, start)
        if fast or was_fast:  # save the switch times while they come in, and once more at the end
            with lock:
                tip = S["tip"]
                if tip and tip["live"]:
                    save_blocks()
        was_fast = fast
        # after a block: every 0.2 s for 2 s (a Bitaxe switches in well under a second), then every 0.5 s
        interval = (0.2 if fast_poll_until - start > 6 else 0.5) if fast else CFG["poll_seconds"]
        # wait out the interval, but start fast polling at once if a block arrives meanwhile
        if new_block.wait(max(0.1, interval - (time.time() - start))):
            time.sleep(0.06)  # the first check ~60 ms after the block: the miners have usually just switched
        new_block.clear()


def braiins_work_loop():
    """Time when Braiins miners get new work after a block.

    Braiins OS doesn't report which block it's mining on, but each pool's
    Getworks counter goes up whenever the pool sends a job. Datum also sends a
    routine refresh about every 2 minutes, so the first change from 150 ms before
    the block until 30 s after is taken as the new-block job (rarely, a refresh
    lands just before it).
    """
    last = {}
    while True:
        braiins_wake.clear()  # a block arriving from here on wakes the wait below at once
        for ip, kind in [(ip, k) for ip, k in list(kind_cache.items()) if k in ("braiins", "mara", "bitmain", "avalon") and ip not in CFG["ignore"]]:
            try:
                pools = cgminer(ip, "pools", timeout=1).get("POOLS", [])
                active = active_pool(pools, guess=kind in ("mara", "bitmain"))
                g = (active.get("URL"), active.get("Getworks")) if active else None
            except Exception:
                continue
            if g is None:
                continue
            if ip in last and g != last[ip]:
                t = now_ms()
                with lock:
                    work_changes.append((t, ip))
                    tip = S["tip"]
                    if tip and tip["live"] and t - tip["seen_ms"] <= 30000:
                        note_switch(tip, ip, t)
            last[ip] = g
        with lock:
            tip = S["tip"]
        # every 0.2 s in the 5 s after a block (a Braiins miner switches well inside a second), every second
        # otherwise. A new block wakes it, and the first check comes ~60 ms later, when the miners have usually
        # just switched, so the steps between checks don't add to the switch time it measures
        if braiins_wake.wait(0.2 if tip and now_ms() - tip["seen_ms"] < 5000 else 1.0):
            time.sleep(0.06)


# ------------------------------------------------------------ derived state

def settings_before_trip(m):
    """The frequency and voltage a Bitaxe had before its latest change, when that change led to the settings it
    runs now (an overheat trip lowers them by itself). None when the history doesn't show it."""
    last = next((e for e in reversed(tuning_history) if e.get("name") == m.get("name")), None)
    if last and (last["to"]["freq"], last["to"]["mv"]) == (m.get("frequency"), m.get("core_mv")):
        return last["from"]
    return None


def miner_status(m, tip):
    if not m.get("ok", False) and m.get("fails", 0) >= 2:
        return "offline", "Not responding"
    if m.get("on_fallback"):
        return "warn", "On fallback pool"
    if m.get("kind") == "bitaxe":
        if m.get("overheat"):
            return "warn", "Overheat safe mode: mining stopped while it cools"
        if m.get("fan_auto") == 0 and (m.get("fan_manual") or 0) >= 100:
            was = settings_before_trip(m)
            return "warn", "Fan stuck at 100%% after an overheat trip%s; then turn auto fan back on" % (
                ": put %s MHz / %s mV back" % (was["freq"], was["mv"]) if was else "")
    if m.get("dead_domains") and m.get("domains"):
        return "warn", "%d of %d chip domains stopped" % (m["dead_domains"], len(m["domains"]))
    if m.get("temp") and ((m["kind"] in ("bitaxe", "thor") and m["temp"] >= 70) or
                          (m["kind"] in ("braiins", "mara", "bitmain", "forge") and m["temp"] >= 85) or
                          (m["kind"] == "avalon" and (m["temp"] >= (m.get("temp_target") or 90) + 5 or
                                                      (m.get("temp_max") or 0) >= 105))):
        return "warn", "Running hot"
    if (m.get("rej_rate") or 0) > REJ_WARN:
        return "warn", "%.1f%% of shares rejected (last %d min)" % (100 * m["rej_rate"], (m.get("rej_window_s") or 3600) // 60)
    exp = m.get("expected_ths")
    if exp and m.get("ths") is not None and m["ths"] < 0.6 * exp and (m.get("uptime") or 0) > 300:
        return "warn", "Hashrate low"
    if isinstance(m.get("last_share"), (int, float)) and m["last_share"] and time.time() - m["last_share"] > 180:
        return "warn", "No shares for %d min" % ((time.time() - m["last_share"]) // 60)
    if tip and m.get("height") and m["height"] <= tip["height"] and now_ms() - tip["seen_ms"] > 20000:
        return "warn", "Working on old block"
    return "ok", "Hashing"


def luck(best, typical):
    """How today's best compares with what's typical for the hashes done (call with lock held)."""
    if not best or not typical:
        return None, None
    ratio = best / typical
    tag = "very lucky" if ratio >= 20 else "lucky" if ratio >= 4 else "quiet" if ratio < 0.5 else "normal"
    return ratio, tag


def merged_daily():
    """Today's per-miner records with each miner under its current name (lock held). A Braiins miner is named
    by its pool worker, so while it fails over to a pool with another worker name, or has none, it shows up
    for a moment as e.g. "S19Kpro" or its IP; those records are folded into the miner's row."""
    alias = {}
    for ip, m in S["miners"].items():
        name = m.get("name")
        if name:
            alias[ip] = name
            alias.setdefault(str(name).lower(), name)
    out = {}
    for name, d in (S["daily"].get("miners") or {}).items():
        key = alias.get(name) or alias.get(str(name).lower()) or name
        r = out.setdefault(key, {"best": 0, "at": None, "hashes": 0.0})
        r["hashes"] += d.get("hashes") or 0
        if (d.get("best") or 0) > r["best"]:
            r["best"], r["at"] = d["best"], d.get("at")
    return out


def track_ever():
    """Keep each miner's all-time best (lock held): the highest of what the miner reports and every best of
    the day seen here. Braiins and Avalon miners reset their own "Best Share" when they restart, so their
    reported number alone can drop below today's. Returns True when a record rose."""
    ever, rose = S["ever"], False
    vals = [(n, d.get("best")) for n, d in merged_daily().items()]
    vals += [(m.get("name"), m.get("best")) for m in S["miners"].values() if m.get("name") and not m.get("other_coin")]
    for name, v in vals:
        if isinstance(v, (int, float)) and v > (ever.get(name) or 0):
            ever[name], rose = v, True
    return rose


def best_today():
    """Each miner's best share today vs the typical best for the hashes it did (hashes / 2^32)."""
    rows, fleet_best, fleet_hashes, fleet_at, fleet_name = [], 0, 0.0, None, None
    pools = {m.get("name"): m.get("pool") for m in S["miners"].values()}
    for name, d in merged_daily().items():
        typical = d["hashes"] / 2 ** 32
        ratio, tag = luck(d["best"], typical)
        exact = pools.get(name) == APP_NAME  # off Solo45, only new records since restart show
        rows.append({"name": name, "best": d["best"], "at": d["at"], "typical": typical, "ratio": ratio, "tag": tag,
                     "exact": exact})
        if not exact:
            continue  # the fleet's luck only counts miners whose bests are tracked exactly
        fleet_hashes += d["hashes"]
        if d["best"] > fleet_best:
            fleet_best, fleet_at, fleet_name = d["best"], d["at"], name
    rows.sort(key=lambda r: r["best"], reverse=True)
    ratio, tag = luck(fleet_best, fleet_hashes / 2 ** 32)
    return {"date": S["daily"].get("date"), "since": S["daily"].get("since"), "miners": rows,
            "fleet": {"best": fleet_best, "at": fleet_at, "name": fleet_name,
                      "typical": fleet_hashes / 2 ** 32, "ratio": ratio, "tag": tag}}


def note_round_shares(shares):
    """Count Solo45's new shares toward the best-share round (lock held). The first round starts with the
    first shares this version sees."""
    rnd = S["round"]
    if not rnd.get("since"):
        rnd.clear()
        rnd.update(since=time.time(), miners={})
    for sh in shares:
        if sh.get("rejected") or not sh.get("worker") or (sh.get("t") or 0) < rnd["since"]:
            continue
        rec = rnd["miners"].setdefault(sh["worker"], {"best": 0, "at": None})
        if (sh.get("share") or 0) > rec["best"]:
            rec["best"], rec["at"] = sh["share"], sh["t"]


def best_round():
    """Each miner's best share since the owner last pressed Refresh, highest first (lock held)."""
    rnd = S["round"]
    rows = [{"name": n, "best": d["best"], "at": d["at"]} for n, d in (rnd.get("miners") or {}).items()]
    rows.sort(key=lambda r: r["best"], reverse=True)
    return {"since": rnd.get("since"), "miners": rows}


def reset_round():
    """Start a new best-share round for every miner."""
    with lock:
        S["round"] = {"since": time.time(), "miners": {}}
        rnd = json.loads(json.dumps(S["round"]))
    try:
        save_json(ROUND_PATH, rnd)
    except OSError:
        pass
    print("best-share round restarted", flush=True)
    return 200, {"ok": True, "since": rnd["since"]}


def solo45_hashes_since(t0, ths_now, now):
    """Hashes Solo45's miners did since t0, from the 30 s hashrate history (lock held). Each reading's rate
    counts until the next one, gaps included (the miners keep hashing while the dashboard is down), the
    newest until now. Before the oldest reading (24 h back), the oldest rate stands in."""
    total, t_prev, r_prev = 0.0, t0, None
    for h in S["history"]:
        if len(h) < 3 or not isinstance(h[2], dict):
            continue
        t, r = h[0], h[2].get(APP_NAME) or 0
        if t > t0:
            total += (r if r_prev is None else r_prev) * (t - t_prev)
            t_prev = t
        r_prev = r
    total += (ths_now if r_prev is None else r_prev) * max(0.0, now - t_prev)
    return total * 1e12


def journey(best, at, name, ths, now):
    """The journey to beat a best share: Solo45's work since that share against the average work it takes
    to find a bigger one (best x 2^32 hashes), and the chance a bigger one would have come by now (lock held)."""
    if not best or not at:
        return None
    need = best * 2 ** 32
    done = solo45_hashes_since(at, ths, now)
    return {"best": best, "at": at, "name": name, "ths": ths, "progress": done / need,
            "chance": 1 - math.exp(-done / need), "expected_s": need / (ths * 1e12) if ths else None}


def month_journey(bt, solo_ths, now):
    """The journey to beat this month's best share on Solo45: the best of this month's finished days, or today's
    (lock held). For a past day, the work since is the rest of that day (none when its time wasn't saved, so the
    numbers are a minimum), each later day's Solo45 hashes (its typical x 2^32), and today's so far."""
    today = S["daily"].get("date") or local_now().strftime("%Y-%m-%d")
    days = [h for h in S["best_history"] if str(h.get("date", ""))[:7] == today[:7] and str(h.get("date")) < today
            and h.get("best")]
    top = max(days, key=lambda h: h["best"], default=None)
    f = bt["fleet"]
    if not top or (f.get("best") or 0) >= top["best"]:
        return journey(f.get("best"), f.get("at"), f.get("name"), solo_ths, now)
    day = datetime.strptime(top["date"], "%Y-%m-%d").replace(tzinfo=local_now().tzinfo)
    start, end = day.timestamp(), (day + timedelta(days=1)).timestamp()
    at = top.get("at") if isinstance(top.get("at"), (int, float)) and start <= top["at"] <= end else None
    done = (top.get("typical") or 0) * 2 ** 32 * ((end - at) / (end - start) if at else 0)
    done += sum((h.get("typical") or 0) * 2 ** 32 for h in S["best_history"] if top["date"] < str(h.get("date", "")) < today)
    done += solo45_hashes_since(S["daily"].get("since") or now, solo_ths, now)
    need = top["best"] * 2 ** 32
    return {"best": top["best"], "at": at or end, "at_known": bool(at), "date": top["date"], "name": top.get("name"),
            "ths": solo_ths, "progress": done / need, "chance": 1 - math.exp(-done / need),
            "expected_s": need / (solo_ths * 1e12) if solo_ths else None}


def miner_extras(m, now):
    """Electricity cost, 24 h uptime, temperature trend and pool-measured hashrate (lock held)."""
    rows = [r for r in S["temps"].get(m.get("name"), []) if r[0] >= now - 86400]
    pool_ths = pool_height = None
    for w in S["solo45"].get("workers") or []:
        if w.get("name") == m.get("name"):
            pool_height = w.get("last_height")
            if now - w.get("connected", now) > 1800:
                pool_ths = w.get("hashrate_1h", 0) / 1e12  # only once it has been connected for a while
    # A miner that doesn't report its block (Thor OS, Braiins OS) shows the block of its latest share instead.
    # Display only: the "Working on old block" warning still uses what the miner itself reports.
    height = {"height": pool_height, "height_src": "pool"} if not m.get("height") and pool_height else {}
    step = max(1, len(rows) // 48)
    return {
        "cost_day": (m.get("power") or 0) / 1000 * 24 * CFG["kwh_price"],
        "uptime_24h": sum(r[3] for r in rows) / len(rows) if len(rows) >= 6 else None,
        "temp_trend": [[r[1], r[2]] for r in rows[::step]],
        "pool_ths": pool_ths,
        "fan_paused_until": (avalon_ctl.get(m.get("ip")) or {}).get("paused_until") if m.get("kind") == "avalon" else None,
        **height,
    }


def switch_stats():
    """Median new-work time per pool over the recent live blocks (lock held)."""
    live = [b for b in S["blocks"] if b.get("live")]
    out = {"blocks": len(live)}
    for key in ("solo45_ms", "datum_ms", "gobrrr_ms"):
        vals = sorted(b[key] for b in live if b.get(key) is not None)
        out[key] = vals[len(vals) // 2] if vals else None
    return out


def work_summary(nd):
    w = S["work"]
    if not w.get("month") or not nd:
        return None
    per_block = nd * 2 ** 32

    def blocks(h):
        return h / per_block if h else 0
    return {"month": w["month"], "since": w.get("since"), "hashes": w["hashes"], "blocks": blocks(w["hashes"]),
            "prev": dict(w["prev"], blocks=blocks(w["prev"]["hashes"])) if w.get("prev") else None}


def snapshot():
    with lock:
        tip = S["tip"]
        now = time.time()
        miners, back = [], []
        for ip in miner_ips():
            m = S["miners"].get(ip)
            if not m or "kind" not in m:
                continue
            st, why = miner_status(m, tip)
            rest = ip in CFG["resting"]
            if rest and st == "offline":
                why = "Resting"
            elif rest and m.get("ok"):
                back.append(ip)  # it answers again: no longer resting
            # a Bitaxe's own "found a block" flag counts only if its best share since restart could be a block
            # (some pools' placeholder jobs set it on every connect)
            bf = bool(m.get("block_found")) and not (m.get("kind") == "bitaxe" and S["netdiff"] and
                                                     (m.get("best_session") or 0) < S["netdiff"])
            miners.append(dict(m, status=st, status_text=why, resting=rest and st == "offline", block_found=bf,
                               **miner_extras(m, now)))
        if back:
            keep = [x for x in CFG["resting"] if x not in back]
            CFG["resting"] = keep
            save_config({"resting": keep})
            print("no longer resting (answering again): %s" % ", ".join(back), flush=True)
        up = [m for m in miners if m["status"] != "offline"]
        total = sum(m.get("ths") or 0 for m in up)
        by_pool = {}
        for m in up:
            by_pool[m["pool"]] = by_pool.get(m["pool"], 0) + (m.get("ths") or 0)
        power = sum(m.get("power") or 0 for m in up)
        nd = S["netdiff"]
        exp_s = nd * 2 ** 32 / (total * 1e12) if nd and total else None

        def odds(ths):
            if not nd or not ths:
                return None
            e = nd * 2 ** 32 / (ths * 1e12)
            return {"expected_s": e, "p_day": 1 - math.exp(-86400 / e),
                    "p_year": 1 - math.exp(-365.25 * 86400 / e)}

        best = max(up + [m for m in miners if m.get("best")],
                   key=lambda m: m.get("best") or 0, default=None)
        bt, br, solo_ths = best_today(), best_round(), by_pool.get(APP_NAME, 0)
        lead = br["miners"][0] if br["miners"] else {}
        return {
            "now_ms": now_ms(),
            "tip": tip,
            "blocks": S["blocks"][:15],
            "gobrrr": S["gobrrr"],
            "solo45": S["solo45"],
            "best_today": bt,
            "best_round": br,
            "journey": {"today": journey(bt["fleet"]["best"], bt["fleet"]["at"], bt["fleet"]["name"], solo_ths, now),
                        "round": journey(lead.get("best"), lead.get("at"), lead.get("name"), solo_ths, now),
                        "month": month_journey(bt, solo_ths, now)},
            "miner_best_ever": dict(S["ever"]),
            "best_history": S["best_history"][-30:],
            "tuning": tuning_history[-60:],
            "work": work_summary(nd),
            "node": S["node"],
            "switch": switch_stats(),
            "miners": miners,
            "totals": {
                "ths": total,
                "by_pool": by_pool,
                "power": power,
                "cost_day": power / 1000 * 24 * CFG["kwh_price"],
                "kwh_price": CFG["kwh_price"],
                "currency": CFG["currency"],
                "timezone": CFG["timezone"],
                "extra_miners": list(CFG["miners"]),
                "j_per_th": power / total if total else None,
                "online": len(up),
                "count": len([m for m in miners if not m["resting"]]),
                "resting": [m["name"] for m in miners if m["resting"]],
                "netdiff": nd,
                "reward_sats": S["reward_sats"],
                "odds": odds(total),
                "odds_by_pool": {p: odds(v) for p, v in by_pool.items()},
                "expected_s": exp_s,
                "best": {"name": best["name"], "diff": best["best"]} if best and best.get("best") else None,
            },
            "history": S["history"],
            "found": S["found"][-5:],
            "payouts": payouts_view(),
            "payout_watch": dict(CFG.get("payout_watch") or {}),
        }


def save_blocks():
    with lock:
        data = [b for b in S["blocks"] if b.get("live")][:50]
    try:
        save_json(BLOCKS_PATH, data)
    except OSError:
        pass


def save_known_miners():
    """Miners that answered in the last day, so a restart still polls one that's on another pool for now."""
    now = time.time()
    with lock:
        known = {ip: m["last_ok"] for ip, m in S["miners"].items() if m.get("last_ok") and now - m["last_ok"] < STALE_MINER_S}
    try:
        save_json(KNOWN_PATH, known)
    except OSError as e:
        print("couldn't save %s: %s" % (KNOWN_PATH, e), flush=True)


def save_all():
    """What the loops save every 30 s to 5 min, saved at once (on the way out, so an update loses nothing)."""
    with lock:
        for path, key in ((HISTORY_PATH, "history"), (TEMPS_PATH, "temps"), (DAILY_PATH, "daily"), (WORK_PATH, "work"),
                          (EVER_PATH, "ever")):
            try:
                save_json(path, S[key])
            except OSError as e:
                print("couldn't save %s: %s" % (path, e), flush=True)
    save_blocks()
    save_known_miners()


def save_dash_settings(data):
    """Electricity price and currency from the dashboard, saved in config.json so they survive restarts."""
    new = {}
    if "kwh_price" in data:
        try:
            price = float(data["kwh_price"])
        except (TypeError, ValueError):
            return 400, {"error": "the price must be a number"}
        if not 0 <= price <= 5:
            return 400, {"error": "the price must be between 0 and 5 per kWh"}
        new["kwh_price"] = round(price, 4)
    if "currency" in data:
        cur = str(data["currency"] or "").strip()
        if not 1 <= len(cur) <= 3 or any(c in cur for c in "<>&\"'"):
            return 400, {"error": "the currency symbol must be 1 to 3 characters, like $ or €"}
        new["currency"] = cur
    if "timezone" in data:  # sent by the page from the browser's own setting
        tz = str(data["timezone"] or "")
        try:
            if tz and (len(tz) > 64 or ".." in tz or ZoneInfo(tz) is None):
                raise ValueError
        except Exception:
            return 400, {"error": "unknown time zone"}
        new["timezone"] = tz
    if not new:
        return 400, {"error": "nothing to save"}
    save_config(new)
    CFG.update(new)
    if "timezone" in new:
        print("time zone set to %s" % (new["timezone"] or "the server's"), flush=True)
    return 200, {"ok": True, "kwh_price": CFG["kwh_price"], "currency": CFG["currency"], "timezone": CFG["timezone"]}


MAX_EXTRA_MINERS = 64


def lan_ipv4(ip):
    """A plain IPv4 address in a private (home network) range, not a network/broadcast or loopback one."""
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
        return False
    a, b, c, d = (int(x) for x in ip.split("."))
    if max(a, b, c, d) > 255 or d in (0, 255):
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def manage_miner(data, probe=None):
    """Add or remove a miner by IP from the dashboard's Settings: one that isn't on Solo45 (another pool, any
    firmware the dashboard can read). A new address is asked first and saved only if a miner answers."""
    probe = probe or poll_one
    action, ip = data.get("action"), str(data.get("ip") or "").strip()
    if not lan_ipv4(ip):
        return 400, {"error": "enter the miner's address on your network, like 192.168.1.50"}
    if action in ("rest", "unrest"):
        with lock:
            if action == "rest" and ip not in S["miners"]:
                return 404, {"error": "no miner at %s on the dashboard" % ip}
            keep = [x for x in CFG["resting"] if x != ip] + ([ip] if action == "rest" else [])
            CFG["resting"] = keep
        save_config({"resting": keep})
        print("miner %s %s" % (ip, "marked resting" if action == "rest" else "no longer resting"), flush=True)
        return 200, {"ok": True, "resting": keep}
    if action == "forget":  # a replaced unit: its tuning changes and voltage floors belonged to the old chip
        with lock:
            name = (S["miners"].get(ip) or {}).get("name")
            if not name:
                return 404, {"error": "no miner at %s on the dashboard" % ip}
            before = len(tuning_history)
            tuning_history[:] = [e for e in tuning_history if e.get("name") != name]
            changes = before - len(tuning_history)
            floors = len(volt_floors.pop(name, None) or {})
            th, vf = list(tuning_history), json.loads(json.dumps(volt_floors))
        save_json(TUNING_PATH, th)
        save_json(VOLT_PATH, vf)
        print("tuning history of %s forgotten (%d changes, %d voltage floors)" % (name, changes, floors), flush=True)
        return 200, {"ok": True, "name": name, "changes": changes, "floors": floors}
    if action == "remove":
        with lock:
            if ip not in CFG["miners"]:
                return 404, {"error": "%s isn't in the list" % ip}
            keep = [x for x in CFG["miners"] if x != ip]
        save_config({"miners": keep})
        with lock:
            CFG["miners"] = keep
            solo_ips = {w.get("ip") for w in S["solo45"].get("workers") or []}
            connected = ip in solo_ips or ip in S["ck_workers"]
            if not connected:
                S["miners"].pop(ip, None)  # off the table now, unless it's connected to the pool
                kind_cache.pop(ip, None)
        print("miner %s removed from the dashboard" % ip, flush=True)
        return 200, {"ok": True, "miners": keep, "connected": connected}
    if action != "add":
        return 400, {"error": "unknown action"}
    with lock:
        if ip in CFG["ignore"]:
            return 400, {"error": "%s is on the ignore list in config.json" % ip}
        if ip in CFG["miners"]:
            return 200, {"ok": True, "miners": list(CFG["miners"]), "already": True}
        if len(CFG["miners"]) >= MAX_EXTRA_MINERS:
            return 400, {"error": "the list is full (%d miners)" % MAX_EXTRA_MINERS}
    try:
        r = probe(ip)
    except Exception as e:
        why = "no answer" if unreachable(e) else "it answered, but not like a miner the dashboard can read"
        return 400, {"error": "no miner found at %s (%s). Check the address and that the miner is on." % (ip, why)}
    with lock:
        keep = CFG["miners"] + [ip] if ip not in CFG["miners"] else list(CFG["miners"])
    save_config({"miners": keep})
    with lock:
        CFG["miners"] = keep
    print("miner %s added to the dashboard (%s, %s)" % (ip, r.get("name"), r.get("model") or r.get("kind")), flush=True)
    return 200, {"ok": True, "miners": keep, "name": r.get("name"), "model": r.get("model") or r.get("kind"),
                 "pool": r.get("pool")}


def save_config(new, section=None):
    """Merge settings into config.json (or one of its sections), keeping everything else in it."""
    with lock:
        try:
            with open(CFG_PATH) as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        (saved.setdefault(section, {}) if section else saved).update(new)
        tmp = CFG_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(saved, f, indent=1)
        os.replace(tmp, CFG_PATH)


def default_gateway(route_file="/proc/net/route"):
    """The IPv4 default gateway, which inside an app container is the Umbrel host itself."""
    try:
        with open(route_file) as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
    except (OSError, ValueError):
        pass
    return None


def post_json(url, data, timeout=5):
    headers = dict(pool_headers(), **{"Content-Type": "application/json"})
    req = urllib.request.Request(url, json.dumps(data).encode(), headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {"error": "HTTP %d" % e.code}


def track_work(ths, dt):
    """Add the fleet's hashes to this month's total (call with lock held)."""
    month = local_now().strftime("%Y-%m")
    w = S["work"]
    if w.get("month") != month:
        prev = {"month": w["month"], "hashes": w["hashes"]} if w.get("month") else w.get("prev")
        S["work"] = w = {"month": month, "hashes": 0.0, "since": time.time(), "prev": prev}
    w["hashes"] += ths * 1e12 * dt


def sample_temps(now):
    """Every 5 minutes: each miner's chip and VR temperature and whether it answered (lock held)."""
    for m in S["miners"].values():
        if "name" not in m:
            continue
        rows = S["temps"].setdefault(m["name"], [])
        rows.append([int(now), m.get("temp"), m.get("temp2"), 1 if m.get("ok") else 0])
        del rows[:-288]


WEEK_SAMPLE_S = 30  # history_loop's step


def track_week(miners, now):
    """Add one 30 s sample of every miner to this week's numbers (lock held)."""
    w = S["week"]
    if not w.get("start"):
        w.update({"start": now, "miners": {}})
    for m in miners:
        name = m.get("name")
        if not name or m.get("resting"):
            continue
        r = w["miners"].setdefault(name, {"n": 0, "up": 0, "ths": 0.0, "wh": 0.0, "acc": 0, "rej": 0, "last": None})
        r["n"] += 1
        if m.get("status") != "offline":
            r["up"] += 1
            r["ths"] += m.get("ths") or 0
            r["wh"] += (m.get("power") or 0) * WEEK_SAMPLE_S / 3600
        acc, rej = m.get("accepted"), m.get("rejected")
        if isinstance(acc, (int, float)) and isinstance(rej, (int, float)) and m.get("status") != "offline":
            last = r["last"]
            if last and acc >= last[0] and rej >= last[1]:
                r["acc"] += acc - last[0]
                r["rej"] += rej - last[1]
            elif last:  # the miner restarted: its counters began again at 0
                r["acc"] += acc
                r["rej"] += rej
            r["last"] = [acc, rej]


def local_at(t):
    try:
        return datetime.fromtimestamp(t, ZoneInfo(CFG["timezone"])) if CFG.get("timezone") else datetime.fromtimestamp(t).astimezone()
    except Exception:
        return datetime.fromtimestamp(t).astimezone()


def week_report(now):
    """(title, message) for the week so far (lock held)."""
    w = S["week"]
    start = w.get("start") or now
    first = local_at(start).strftime("%Y-%m-%d")
    bests = {}  # name -> best share this week: each finished day's records, then today's
    for h in S["best_history"]:
        if isinstance(h, dict) and str(h.get("date") or "") >= first:
            for name, v in (h.get("miners") or {}).items():
                if isinstance(v, (int, float)) and v > bests.get(name, 0):
                    bests[name] = v
    for name, d in merged_daily().items():
        if (d.get("best") or 0) > bests.get(name, 0):
            bests[name] = d["best"]
    rows, tot_ths, tot_wh = [], 0.0, 0.0
    for name, r in w.get("miners", {}).items():
        if not r["n"] or not r["up"]:
            continue
        ths, cost = r["ths"] / r["n"], r["wh"] / 1000 * CFG["kwh_price"]
        tot_ths += ths
        tot_wh += r["wh"]
        shares = r["acc"] + r["rej"]
        rows.append((ths, "%s: %s, online %d%%%s, best %s, %s%.2f" % (
            name, ("%.0f TH/s" % ths) if ths >= 10 else ("%.2f TH/s" % ths), round(100 * r["up"] / r["n"]),
            (", %.2f%% rejected" % (100 * r["rej"] / shares)) if shares >= 50 else "",
            fmt_diff(bests[name]) if bests.get(name) else "-", CFG["currency"], cost)))
    rows.sort(key=lambda x: -x[0])
    days = (now - start) / 86400
    top = max(bests.items(), key=lambda kv: kv[1]) if bests else None
    found = [f for f in S["found"] if isinstance(f, dict) and (f.get("t") or 0) / 1000 >= start]
    lines = ["%s to %s (%.1f days)" % (local_at(start).strftime("%a %b %d"), local_at(now).strftime("%a %b %d"), days),
             "Fleet: %.0f TH/s on average, %.0f kWh, %s%.2f" % (tot_ths, tot_wh / 1000, CFG["currency"], tot_wh / 1000 * CFG["kwh_price"]),
             "Best share: %s (%s)" % (fmt_diff(top[1]), top[0]) if top else "Best share: -",
             "Blocks found: %d" % len(found), ""] + [r[1] for r in rows]
    return APP_NAME + " weekly report", "\n".join(lines)


def maybe_send_week(now):
    """Sunday from 9 AM: send the week's report once and start a new week."""
    lt = local_now()
    if lt.weekday() != 6 or lt.hour < 9:
        return
    key = lt.strftime("%Y-%m-%d")
    with lock:
        w = S["week"]
        if w.get("sent") == key:
            return
        if now - (w.get("start") or now) < 86400:  # less than a day of numbers: the first report comes next week
            w["sent"] = key
            return
        title, body = week_report(now)
    send_alert("weekly", title, body, 3, "bar_chart")
    with lock:
        S["week"] = {"start": now, "miners": {}, "sent": key}
        week = json.loads(json.dumps(S["week"]))
    try:
        save_json(WEEK_PATH, week)
    except OSError:
        pass


def week_now():
    """The report for the week so far, sent now (the Send button); the week goes on."""
    c = CFG["notify"]
    if not c.get("topic"):
        return 400, {"error": "save a topic first"}
    with lock:
        title, body = week_report(time.time())
    try:
        ntfy_send(title + " (so far)", body, 3, "bar_chart")
    except Exception as e:
        return 502, {"error": "couldn't send it: %s" % e}
    with lock:
        S["notify_log"].insert(0, {"t": time.time(), "title": title + " (so far)"})
        del S["notify_log"][10:]
    return 200, {"ok": True, "report": body}


def history_loop():
    last_save = time.time()
    n = 0
    while True:
        time.sleep(30)
        n += 1
        full = snapshot()
        snap = full["totals"]
        with lock:
            track_week(full["miners"], time.time())
            week = json.loads(json.dumps(S["week"]))
            S["history"].append([int(time.time()), round(snap["ths"], 3),
                                 {k: round(v, 3) for k, v in snap["by_pool"].items()}])
            del S["history"][:-2880]
            track_work(snap["ths"], 30)
            if n % 10 == 1:
                sample_temps(time.time())
            daily = json.loads(json.dumps(S["daily"]))
            rnd = json.loads(json.dumps(S["round"]))
            work = dict(S["work"])
            ever = dict(S["ever"]) if track_ever() else None
        try:
            save_json(DAILY_PATH, daily)
            save_json(WORK_PATH, work)
            save_json(WEEK_PATH, week)
            if rnd.get("since"):
                save_json(ROUND_PATH, rnd)
            if ever:
                save_json(EVER_PATH, ever)
        except OSError:
            pass
        if time.time() - last_save > 300:
            with lock:
                hist = list(S["history"])
                temps = json.loads(json.dumps(S["temps"]))
            try:
                save_json(HISTORY_PATH, hist)
                save_json(TEMPS_PATH, temps)
            except OSError:
                pass
            last_save = time.time()
            if malloc_trim:  # the dashboard's many threads leave freed memory behind; give it back every 5 min
                malloc_trim(0)


def state_push_loop():
    n = 0
    while True:
        time.sleep(2)
        n += 1
        if subscribers:
            snap = snapshot()
            if n % 15:  # the 24 h chart data only changes every 30 s, and it's most of the size
                snap.pop("history", None)
                snap.pop("tuning", None)  # changes rarely; sent with the chart data
            broadcast("state", snap)


# -------------------------------------------------------------- phone alerts

NOTIFY_KINDS = ("block", "best", "offline", "hot", "node", "weekly")


def fmt_diff(d):
    for unit, v in (("T", 1e12), ("G", 1e9), ("M", 1e6), ("K", 1e3)):
        if d >= v:
            return "%.2f %s" % (d / v, unit)
    return "%.0f" % d


def read_ntfy_token():
    try:
        with open(NTFY_TOKEN_PATH) as f:
            return f.read().strip()
    except OSError:
        return ""


def ntfy_send(title, message, priority=3, tags=""):
    """Post one message to the user's ntfy topic. Titles go in an HTTP header, so they're kept ASCII."""
    cfg = CFG["notify"]
    headers = {"Title": title.encode("ascii", "replace").decode(), "Priority": str(priority)}
    if tags:
        headers["Tags"] = tags
    if cfg.get("click"):
        headers["Click"] = cfg["click"]  # tapping the alert opens the dashboard
    token = read_ntfy_token()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(cfg["server"].rstrip("/") + "/" + cfg["topic"], message.encode(), headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status


def send_alert(kind, title, message, priority=4, tags="warning"):
    """Send an alert if alerts are on and this kind is wanted; True once it went out."""
    cfg = CFG["notify"]
    if not (cfg.get("on") and cfg.get("topic")) or not cfg["events"].get(kind, True):
        return False
    try:
        ntfy_send(title, message, priority, tags)
    except Exception as e:
        print("alert not sent (%s): %s" % (title, e), flush=True)
        return False
    with lock:
        S["notify_log"].insert(0, {"t": time.time(), "title": title})
        del S["notify_log"][10:]
    print("alert sent: %s" % title, flush=True)
    return True


def notify_conditions(snap):
    """Problems going on right now: {key: (kind, title, message, title once it's fixed)}."""
    out = {}
    for m in snap["miners"]:
        name = m.get("name") or m["ip"]
        if m.get("resting"):
            continue
        if m["status"] == "offline":
            out["offline:" + name] = ("offline", "%s is not responding" % name,
                                      "%s (%s) isn't answering. Check its power and Wi-Fi." % (name, m["ip"]),
                                      "%s is back" % name)
        elif m.get("on_fallback"):
            out["backup:" + name] = ("offline", "%s is on its backup pool" % name,
                                     "%s is mining on %s instead of its main pool." % (name, m.get("pool") or "its backup pool"),
                                     "%s is back on its main pool" % name)
        if m.get("status_text") == "Running hot":
            out["hot:" + name] = ("hot", "%s is running hot" % name,
                                  "%s: chip at %s C, fan %s%%." % (name, round(m.get("temp") or 0), round(m.get("fan") or 0)),
                                  "%s has cooled down" % name)
    node = snap.get("node") or {}
    if node.get("ok") is False:
        out["node:down"] = ("node", "Your node isn't answering",
                            "The dashboard can't reach Bitcoin Core: %s" % node.get("error", "no reply"),
                            "Your node is answering again")
    elif node.get("ok") and (not node.get("synced") or (node.get("headers") or 0) > node["height"]):
        out["node:behind"] = ("node", "Your node is behind",
                              "Your node is on block %s, but the network is at %s, so your miners are working on an old block."
                              % ("{:,}".format(node["height"]), "{:,}".format(max(node.get("headers") or 0, node["height"]))),
                              "Your node has caught up")
    so = snap.get("solo45") or {}
    if so.get("checked") and not so.get("up"):
        out["pool:down"] = ("node", APP_NAME + " isn't responding",
                            "The Solo45 pool isn't answering (%s). Your miners will switch to their backup pools." % so.get("error", "no reply"),
                            APP_NAME + " is back")
    elif so.get("up") and (so.get("proposal") or {}).get("ok") is False:
        out["pool:check"] = ("node", "Your node rejected Solo45's test block",
                             "Result: %s. A block found now might be invalid; point your miners at their backup pool until it's fixed."
                             % so["proposal"].get("result"),
                             APP_NAME + "'s test blocks pass again")
    return out


def notify_events(snap, memo):
    """One-off events since the last look: [(kind, title, message, priority, tags)]. The first look only
    takes note of what's already there, so nothing old is sent when the dashboard (re)starts."""
    events, first = [], "found" not in memo
    found = {"%s:%s" % (f["t"], f["msg"]): f["msg"] for f in snap.get("found") or []}
    found.update({"miner:" + m["ip"]: "%s reports that it found a block!" % m.get("name")
                  for m in snap["miners"] if m.get("block_found")})
    reward = (snap.get("totals") or {}).get("reward_sats")
    for key, msg in found.items():
        if not first and key not in memo["found"]:
            events.append(("block", "BLOCK FOUND!", msg.replace(APP_NAME + ": ", "") + (
                ". Reward about %.4f BTC." % (reward / 1e8) if reward else ""), 5, "tada,moneybag"))
    memo["found"] = set(found) | memo.get("found", set())
    so = snap.get("solo45") or {}
    best = so.get("best_ever") or {}
    if so.get("up") and best.get("diff"):
        if memo.get("best") and best["diff"] > memo["best"]:
            nd = (snap.get("totals") or {}).get("netdiff")
            events.append(("best", "New best share ever: %s" % fmt_diff(best["diff"]),
                           "%s found a %s share%s." % (best.get("worker"), fmt_diff(best["diff"]),
                                                      ", about 1/%s of a block" % "{:,}".format(round(nd / best["diff"])) if nd else ""),
                           3, "star"))
        memo["best"] = max(best["diff"], memo.get("best") or 0)
    fb = (so.get("policy") or {}).get("fallback_height")
    if fb and not first and fb != memo.get("fallback"):
        events.append(("node", "A filtered job failed your node's check",
                       "Block %s: Solo45 mined the node's own template instead, so nothing was lost, but the template "
                       "policy has a bug. Please report it." % "{:,}".format(fb), 4, "warning"))
    memo["fallback"] = fb or memo.get("fallback")
    return events


def notify_loop():
    """Every 20 s: send alerts for new events, and for problems that last longer than after_min minutes
    (with a short all-clear once they're over)."""
    memo, active = {}, {}  # active: key -> {"since", "sent", "kind", "fixed", "retry"}
    while True:
        time.sleep(20)
        try:
            snap, now = snapshot(), time.time()
            for ev in notify_events(snap, memo):
                send_alert(*ev)
            maybe_send_week(now)
            current = notify_conditions(snap)
            resting = {"offline:" + (m.get("name") or m["ip"]) for m in snap["miners"] if m.get("resting")}
            for key in [k for k in active if k not in current]:
                a = active.pop(key)
                if a["sent"] and key not in resting:
                    send_alert(a["kind"], a["fixed"], "All clear.", 2, "white_check_mark")
            wait = max(1, int(CFG["notify"].get("after_min") or 10)) * 60
            for key, (kind, title, message, fixed) in current.items():
                a = active.setdefault(key, {"since": now, "sent": False, "kind": kind, "fixed": fixed, "retry": 0})
                if not a["sent"] and now - a["since"] >= wait and now >= a["retry"]:
                    a["sent"] = send_alert(kind, title, message, 4, "fire" if kind == "hot" else "warning")
                    a["retry"] = now + 300  # if it didn't go out (alerts off, or ntfy unreachable), look again later
        except Exception as e:
            print("notify_loop error: %r" % e, flush=True)


def notify_status():
    c = CFG["notify"]
    with lock:
        log = list(S["notify_log"])
    return {"on": c["on"], "server": c["server"], "topic": c["topic"], "after_min": c["after_min"],
            "events": c["events"], "token_set": bool(read_ntfy_token()), "log": log}


def save_notify_settings(data):
    """Phone alert settings from the dashboard, saved in config.json (the token in its own file)."""
    c, new = CFG["notify"], {}
    if "on" in data:
        new["on"] = bool(data["on"])
    if "topic" in data:
        topic = str(data["topic"] or "").strip()
        if topic and not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", topic):
            return 400, {"error": "the topic can only use letters, numbers, - and _ (6 to 64 characters)"}
        new["topic"] = topic
    if "server" in data:
        server = str(data["server"] or "").strip().rstrip("/") or "https://ntfy.sh"
        if len(server) > 200 or not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[A-Za-z0-9._~\-/]*)?", server):
            return 400, {"error": "the server must be an address like https://ntfy.sh"}
        new["server"] = server
    if "after_min" in data:
        try:
            val = int(data["after_min"])
        except (TypeError, ValueError):
            return 400, {"error": "the waiting time must be a number of minutes"}
        if not 1 <= val <= 240:
            return 400, {"error": "the waiting time must be 1 to 240 minutes"}
        new["after_min"] = val
    if isinstance(data.get("events"), dict):
        new["events"] = dict(c["events"], **{k: bool(v) for k, v in data["events"].items() if k in NOTIFY_KINDS})
    if "click" in data:
        click = str(data["click"] or "")
        new["click"] = click if re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?/?", click) else ""
    token = str(data.get("token") or "").strip()
    if token and not re.fullmatch(r"[A-Za-z0-9_.\-]{1,200}", token):
        return 400, {"error": "that doesn't look like an ntfy access token"}
    if new.get("on", c["on"]) and not new.get("topic", c["topic"]):
        return 400, {"error": "choose a topic first"}
    if token or data.get("clear_token"):
        fd = os.open(NTFY_TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(token)
    if new:
        save_config(new, "notify")
        c.update(new)
    return 200, dict(notify_status(), ok=True)


def notify_test():
    c = CFG["notify"]
    if not c.get("topic"):
        return 400, {"error": "save a topic first"}
    t = snapshot()["totals"]
    try:
        ntfy_send(APP_NAME + " test", "Alerts from " + APP_NAME + " reach this phone. Right now: %d of %d miners hashing, %.0f TH/s."
                  % (t["online"], t["count"], t["ths"]), 3, "wave")
    except urllib.error.HTTPError as e:
        return 502, {"error": "the ntfy server answered %d %s" % (e.code, e.reason)}
    except Exception as e:
        return 502, {"error": "couldn't reach %s: %s" % (c["server"], e)}
    with lock:
        S["notify_log"].insert(0, {"t": time.time(), "title": APP_NAME + " test"})
        del S["notify_log"][10:]
    return 200, {"ok": True}


# ------------------------------------------------------------ pool payouts (opt-in)

PAYOUT_EVERY_S = 1800
ELECTRUM = [("bch.imaginary.cash", 50002), ("electroncash.de", 50002), ("bch.loping.net", 50002)]
MEMPOOL_API = "https://mempool.space/api"
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BTC_ADDR = re.compile(r"^(bc1[02-9ac-hj-np-z]{8,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$")
payouts_wake = threading.Event()


def cashaddr_script(addr):
    """The output script of a CashAddr P2PKH (q...) or P2SH (p...) address."""
    data = [B32.find(c) for c in addr.lower().split(":", 1)[-1][:-8]]
    if -1 in data:
        raise ValueError("not a CashAddr")
    acc = bits = 0
    payload = []
    for v in data:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            payload.append((acc >> bits) & 255)
    kind, h = payload[0] >> 3, bytes(payload[1:21])
    if kind == 0:
        return bytes([0x76, 0xa9, 0x14]) + h + bytes([0x88, 0xac])
    if kind == 1:
        return bytes([0xa9, 0x14]) + h + bytes([0x87])
    raise ValueError("unknown CashAddr type")


class Electrum:
    """A public Bitcoin Cash Electrum (Fulcrum) server, over TLS; the first one that answers."""
    def __init__(self, timeout=20):
        self.f, self.n = None, 0
        err = None
        for host, port in ELECTRUM:
            try:
                s = ssl.create_default_context().wrap_socket(socket.create_connection((host, port), timeout),
                                                             server_hostname=host)
                self.f = s.makefile("rwb")
                self.call("server.version", ["solo45-dashboard", "1.4"])
                return
            except Exception as e:
                err = e
        raise RuntimeError("no Bitcoin Cash server answered (%s)" % err)

    def call(self, method, params):
        self.n += 1
        self.f.write((json.dumps({"id": self.n, "method": method, "params": params}) + "\n").encode())
        self.f.flush()
        reply = json.loads(self.f.readline())
        if reply.get("error"):
            raise RuntimeError("%s: %s" % (method, reply["error"]))
        return reply["result"]


def fetch_bch(addr, known):
    """New payments to a BCH address: {txid: [t, sats, coinbase]} for txids not in `known` (net of its own inputs)."""
    spk = cashaddr_script(addr)
    el = Electrum()
    cache = {}

    def tx(txid):
        if txid not in cache:
            cache[txid] = el.call("blockchain.transaction.get", [txid, True])
        return cache[txid]
    out = {}
    for h in el.call("blockchain.scripthash.get_history", [hashlib.sha256(spk).digest()[::-1].hex()]):
        if h["height"] <= 0 or h["tx_hash"] in known:
            continue
        t = tx(h["tx_hash"])
        got = sum(round(o["value"] * 1e8) for o in t["vout"] if o["scriptPubKey"]["hex"] == spk.hex())
        spent, coinbase = 0, False
        for i in t["vin"]:
            if "coinbase" in i:
                coinbase = True
                continue
            prev = tx(i["txid"])["vout"][i["vout"]]
            if prev["scriptPubKey"]["hex"] == spk.hex():
                spent += round(prev["value"] * 1e8)
        out[h["tx_hash"]] = [t.get("blocktime") or t.get("time"), got - spent, coinbase]
    return out


def fetch_btc(addr, known):
    """New payments to a BTC address from mempool.space (confirmed only)."""
    out, last = {}, None
    for _ in range(20):  # at most 500 transactions back
        page = http_json(MEMPOOL_API + "/address/%s/txs/chain%s" % (addr, "/" + last if last else ""), timeout=20)
        if not page:
            break
        for t in page:
            if t["txid"] in known or not t["status"].get("block_time"):
                continue
            got = sum(o["value"] for o in t["vout"] if o.get("scriptpubkey_address") == addr)
            spent = sum((i.get("prevout") or {}).get("value", 0) for i in t["vin"]
                        if (i.get("prevout") or {}).get("scriptpubkey_address") == addr)
            out[t["txid"]] = [t["status"]["block_time"], got - spent, any(i.get("is_coinbase") for i in t["vin"])]
        if len(page) < 25 or page[-1]["txid"] in known:
            break
        last = page[-1]["txid"]
    return out


def payouts_loop():
    """Every 30 minutes (and right after the addresses change): what the watched addresses received."""
    saved = load_json(PAYOUTS_PATH, {})
    with lock:
        S["payouts"] = saved if isinstance(saved, dict) else {}
    while True:
        for coin, fetch in (("bch", fetch_bch), ("btc", fetch_btc)):
            addr = (CFG.get("payout_watch") or {}).get(coin) or ""
            with lock:
                p = S["payouts"].get(coin) or {}
                if p.get("addr") != addr:
                    p = {"addr": addr, "txs": {}}  # a new address: start over
                known = dict(p.get("txs") or {})
            if not addr:
                with lock:
                    S["payouts"].pop(coin, None)
                continue
            try:
                new = fetch(addr, known)
                known.update(new)
                err = None
            except Exception as e:
                err = str(e)[:160]
                print("payouts %s: %s" % (coin.upper(), err), flush=True)
            with lock:
                S["payouts"][coin] = {"addr": addr, "checked": time.time(), "error": err, "txs": known}
        with lock:
            data = json.loads(json.dumps(S["payouts"]))
        try:
            save_json(PAYOUTS_PATH, data)
        except OSError:
            pass
        payouts_wake.wait(PAYOUT_EVERY_S)
        payouts_wake.clear()


def payouts_view():
    """What the page shows: per coin the address, when it was checked, and the payments, newest first (lock held)."""
    out = {}
    for coin, p in (S["payouts"] or {}).items():
        rx = sorted(([v[0], v[1], v[2], k] for k, v in (p.get("txs") or {}).items() if v[1] > 0 and v[0]), reverse=True)
        out[coin] = {"addr": p.get("addr"), "checked": p.get("checked"), "error": p.get("error"), "rx": rx[:400]}
    return out


def set_payout_watch(data):
    """The addresses the Payouts card watches (empty = off)."""
    new = {}
    for coin in ("btc", "bch"):
        a = str(data.get(coin) or "").strip()
        if coin == "bch" and a:
            if not CASHADDR.match(a):
                return 400, {"error": "that isn't a Bitcoin Cash address (bitcoincash:q... or q...)"}
            a = a.lower() if a.lower().startswith("bitcoincash:") else "bitcoincash:" + a.lower()
            try:
                cashaddr_script(a)
            except ValueError as e:
                return 400, {"error": "that isn't a Bitcoin Cash address: %s" % e}
        if coin == "btc" and a and not BTC_ADDR.match(a):
            return 400, {"error": "that isn't a Bitcoin address"}
        new[coin] = a
    save_config({"payout_watch": new})
    with lock:
        CFG["payout_watch"] = new
    payouts_wake.set()
    return 200, {"ok": True, "payout_watch": new}


# ------------------------------------------------------------ home-screen widget

def short_num(n):
    for unit, v in (("B", 1e9), ("M", 1e6), ("K", 1e3)):
        if n >= v:
            return ("%.1f" % (n / v)).rstrip("0").rstrip(".") + unit
    return "%d" % n


def widget():
    """The umbrelOS home-screen widget (type four-stats): hashrate, miners, today's best share, block odds."""
    snap = snapshot()
    t, fleet = snap["totals"], snap["best_today"]["fleet"]
    ths = t["ths"] or 0
    rate = ("%.2f" % (ths / 1000), "PH/s") if ths >= 1000 else ("%.3g" % ths if ths else "0", "TH/s")
    best = fmt_diff(fleet["best"]).split() + [""] if fleet.get("best") else ["-", ""]
    p_day = (t.get("odds") or {}).get("p_day")
    return {"type": "four-stats", "refresh": "30s", "link": "", "items": [
        {"title": "Hashrate", "text": rate[0], "subtext": rate[1]},
        {"title": "Miners", "text": "%d/%d" % (t["online"], t["count"]), "subtext": "online"},
        {"title": "Best today", "text": best[0], "subtext": best[1]},
        {"title": "Block odds", "text": "1/" + short_num(1 / p_day) if p_day else "-", "subtext": "per day"},
    ]}


# ---------------------------------------------------------- backup and restore

BACKUP_NOTIFY_KEYS = ("on", "server", "topic", "after_min", "events")


def solo45_get(path, timeout=5):
    return http_json(SOLO45 + path, timeout=timeout, headers=pool_headers())


def make_backup():
    """Everything the user set up, in one file: Solo45's settings plus the dashboard's. No secrets (ntfy
    token), no statistics or logs."""
    return {
        "solo45_backup": 1,
        "made": local_now().isoformat(timespec="seconds"),
        "pool": solo45_get("/api/export"),
        "dashboard": {
            "kwh_price": CFG["kwh_price"], "currency": CFG["currency"], "miners": CFG["miners"], "ignore": CFG["ignore"],
            "resting": CFG["resting"],
            "payout_watch": dict(CFG.get("payout_watch") or {}),
            "notify": {k: CFG["notify"][k] for k in BACKUP_NOTIFY_KEYS},
            "volt_floors": json.loads(json.dumps(volt_floors)),
            "avalon_fan": dict(CFG.get("avalon_fan") or {}), "avalon_target": dict(CFG.get("avalon_target") or {}),
        },
    }


def restore_avalon(fans, targets):
    """The Avalon fan choices from a backup, with the same limits as the Avalon card. Returns how many miners."""
    ip_ok = lambda ip: bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(ip)))
    fans = {ip: int(v) for ip, v in (fans or {}).items() if ip_ok(ip) and isinstance(v, int) and not isinstance(v, bool)
            and AVALON_FAN_MIN <= v <= 100} if isinstance(fans, dict) else {}
    targets = {ip: int(v) for ip, v in (targets or {}).items() if ip_ok(ip) and isinstance(v, int) and not isinstance(v, bool)
               and AVALON_TARGET_RANGE[0] <= v <= AVALON_TARGET_RANGE[1]} if isinstance(targets, dict) else {}
    fans = {ip: v for ip, v in fans.items() if ip not in targets}  # one choice per miner: holding a temperature wins
    if not fans and not targets:
        return 0
    save_config({"avalon_fan": fans, "avalon_target": targets})
    with lock:
        CFG["avalon_fan"], CFG["avalon_target"] = fans, targets
        avalon_ctl.clear()
    return len(set(fans) | set(targets))


def restore_backup(data):
    """Load a file made by make_backup. Each part goes through the same checks as a change on the dashboard;
    a part that fails is reported and the rest still applies."""
    if not isinstance(data, dict) or data.get("solo45_backup") != 1:
        return 400, {"error": "that isn't a Solo45 settings backup"}
    done, errors = [], []

    def step(label, result):
        code, reply = result
        (done.append(label) if code == 200 else errors.append("%s: %s" % (label, reply.get("error", code))))

    dash = data.get("dashboard") or {}
    if "kwh_price" in dash or "currency" in dash:
        step("electricity price", save_dash_settings({k: dash[k] for k in ("kwh_price", "currency") if k in dash}))
    lists = {k: [ip for ip in dash.get(k) or [] if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(ip))] for k in ("miners", "ignore", "resting")}
    if any(lists.values()):
        save_config(lists)
        CFG.update(lists)
        done.append("miner list")
    # an "ai" part (backups from before 0.1.50) is skipped: the assistant is gone
    if isinstance(dash.get("volt_floors"), dict) and dash["volt_floors"]:
        n = restore_volt_floors(dash["volt_floors"])
        if n:
            done.append("voltage floors for %d miner%s" % (n, "s"[n == 1:]))
    av = restore_avalon(dash.get("avalon_fan"), dash.get("avalon_target"))
    if av:
        done.append("Avalon fan settings for %d miner%s" % (av, "s"[av == 1:]))
    if dash.get("notify"):
        step("phone alerts", save_notify_settings({k: v for k, v in dash["notify"].items() if k in BACKUP_NOTIFY_KEYS}))
    if data.get("pool"):
        try:
            code, reply = post_json(SOLO45 + "/api/restore", data["pool"], timeout=30)
        except OSError as e:
            code, reply = 502, {"error": APP_NAME + " is not responding: %s" % e}
        if code == 200:
            done.extend(reply.get("restored", []))
            errors.extend(reply.get("errors", []))
        else:
            errors.append(APP_NAME + ": %s" % reply.get("error", code))
    print("settings restored from a backup: %s%s" % (", ".join(done) or "nothing",
                                                     "; problems: " + "; ".join(errors) if errors else ""), flush=True)
    return 200, {"ok": not errors, "restored": done, "errors": errors}


# ------------------------------------------------------------------- server

INDEX = os.path.join(BASE, "index.html")


def named_page(raw):
    """A page with this dashboard's own pool name: __OWN_POOL__ for the page's code, and the shown text
    (every "Solo45" that isn't part of a longer word or name) when the app has another name."""
    html = raw.decode("utf-8")
    if APP_NAME != "Solo45":  # the shown text first, so the name filled in below isn't renamed again
        html = re.sub(r"(?<![\w.])Solo45(?![\w])", lambda m: APP_NAME, html)
    return html.replace("__OWN_POOL__", APP_NAME.replace("\\", "").replace('"', "")).encode("utf-8")
STATIC_DIR = os.path.join(BASE, "static")
ICONS = ("icon-192.png", "icon-512.png", "apple-touch-icon.png", "logo-mark.png")
MANIFEST = json.dumps({  # lets phones add the dashboard to the home screen as an app
    "name": APP_NAME, "short_name": APP_NAME, "start_url": "/", "display": "standalone",
    "background_color": "#0d1014", "theme_color": "#0d1014",
    "icons": [{"src": "icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
              {"src": "icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}],
}).encode()


PRIVATE_READS = ("/api/state", "/api/shares", "/events")
refused_at = {}  # ip -> when a refusal from it was last logged


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        # the live data shows payout addresses and the miners' addresses on your network: through the Umbrel
        # login only (the home-screen widget's four numbers stay open, umbrelOS fetches those itself)
        if path in PRIVATE_READS and not self.from_proxy("a read of " + path):
            return self.send(403, b'{"error":"only available through the Umbrel login"}', "application/json")
        if path in ("/odds", "/odds.html"):
            with open(os.path.join(BASE, "odds.html"), "rb") as f:
                return self.send(200, named_page(f.read()), "text/html; charset=utf-8")
        if path in ("/", "/index.html"):
            with open(INDEX, "rb") as f:
                self.send(200, named_page(f.read()), "text/html; charset=utf-8")
        elif path == "/api/state":
            self.send(200, json.dumps(snapshot()).encode(), "application/json")
        elif path == "/collapse.js":
            with open(os.path.join(STATIC_DIR, "collapse.js"), "rb") as f:
                self.send(200, f.read(), "text/javascript; charset=utf-8")
        elif path == "/manifest.webmanifest":
            self.send(200, MANIFEST, "application/manifest+json")
        elif path.lstrip("/") in ICONS or path == "/favicon.ico":
            try:
                with open(os.path.join(STATIC_DIR, "logo-mark.png" if path == "/favicon.ico" else path.lstrip("/")), "rb") as f:
                    self.send(200, f.read(), "image/png")
            except OSError:
                self.send(404, b"not found", "text/plain")
        elif path == "/api/shares":
            with lock:
                shares = list(S["shares"])
            self.send(200, json.dumps(shares).encode(), "application/json")
        elif path == "/api/widget":  # fetched by umbrelOS for the home-screen widget
            self.send(200, json.dumps(widget()).encode(), "application/json")
        elif path == "/api/backup":
            if not self.from_proxy("a settings backup"):  # it holds the payout address and alert topic
                return self.send(403, b'{"error":"only available through the Umbrel login"}', "application/json")
            try:
                body = json.dumps(make_backup(), indent=1).encode()
            except Exception as e:
                return self.send(502, json.dumps({"error": "couldn't read Solo45's settings: %s" % e}).encode(), "application/json")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="solo45-settings-%s.json"' % local_now().strftime("%Y-%m-%d"))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/notify/status":
            if not self.from_proxy("a read of the alert settings"):  # the topic lets someone read the alerts
                return self.send(403, b'{"error":"only available through the Umbrel login"}', "application/json")
            self.send(200, json.dumps(notify_status()).encode(), "application/json")
        elif path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            # 20 updates (~40 s of state) is plenty for a reader that keeps up; one that doesn't gets dropped in
            # broadcast(), and a write blocked for 30 s ends the connection (each stuck one held a thread and
            # ~20 MB of queued updates: a closed tab behind the Umbrel proxy otherwise stays open forever)
            q = queue.Queue(maxsize=20)
            subscribers.add(q)
            self.connection.settimeout(30)
            try:
                q.put_nowait("event: state\ndata: %s\n\n" % json.dumps(snapshot()))
                while q in subscribers or not q.empty():
                    try:
                        msg = q.get(timeout=15)
                    except queue.Empty:
                        msg = ": ping\n\n"
                    self.wfile.write(msg.encode())
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                subscribers.discard(q)
        else:
            self.send(404, b"not found", "text/plain")

    def from_proxy(self, what="a change"):
        """In the Umbrel app, other apps can reach this server directly on the app network, bypassing the
        Umbrel login, so changes (and private reads) are only accepted from the Umbrel login: umbrelOS's app
        gateway, which connects from the host (the container's default gateway), or an app_proxy container
        (SOLO45_PROXY_HOST) on umbrelOS versions that use one."""
        host = os.environ.get("SOLO45_PROXY_HOST")
        if not host:
            return True  # running on its own, outside the Umbrel app
        allowed = set()
        gw = default_gateway()
        if gw:
            allowed.add(gw)
        try:
            allowed |= {a[4][0] for a in socket.getaddrinfo(host, None)}
        except OSError:
            pass
        ip = self.client_address[0]
        ok = ip in allowed
        if not ok and time.time() - refused_at.get(ip, 0) > 60:  # log it, at most once a minute per address
            refused_at[ip] = time.time()
            print("refused %s from %s (accepted: %s)" % (what, ip, ", ".join(sorted(allowed)) or "none"), flush=True)
        return ok

    def same_origin(self):
        """Changes only from the dashboard's own page. Another website open in the same browser could otherwise
        send one here, with the Umbrel login riding along (say, a new payout address). Browsers mark such a
        request Sec-Fetch-Site cross-site or same-site (another app on the Umbrel); older ones still send an
        Origin that isn't this page's. A request with neither header isn't from a browser page."""
        site = self.headers.get("Sec-Fetch-Site")
        if site:
            return site in ("same-origin", "none")
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return urllib.parse.urlsplit(origin).netloc in {self.headers.get("Host"), self.headers.get("X-Forwarded-Host")}

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            limit = 200000 if path == "/api/restore" else 20000
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > limit:
                self.close_connection = True  # the body is left unread: this connection can't carry another request
                return self.send(413, b'{"error":"request too large"}', "application/json")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("not a JSON object")
        except ValueError:
            return self.send(400, b'{"error":"bad request"}', "application/json")
        if not self.from_proxy():
            return self.send(403, b'{"error":"changes are only accepted through the Umbrel login"}', "application/json")
        if not self.same_origin():
            ip = self.client_address[0]
            if time.time() - refused_at.get(ip, 0) > 60:  # log it, at most once a minute per address
                refused_at[ip] = time.time()
                print("refused %s from another site (Sec-Fetch-Site %s, Origin %s, Host %s)" % (
                    path, self.headers.get("Sec-Fetch-Site"), self.headers.get("Origin"), self.headers.get("Host")), flush=True)
            return self.send(403, b'{"error":"changes are only accepted from the Solo45 dashboard itself"}', "application/json")
        if path in ("/api/solo45/worker", "/api/solo45/settings", "/api/solo45/policy", "/api/solo45/payout"):
            # per-miner difficulty and pool-wide settings, passed on to the pool (which only accepts them from here)
            try:
                api = {"worker": "solo45_settings_api", "settings": "solo45_pool_settings_api", "policy": "solo45_policy_api",
                       "payout": "solo45_payout_api"}
                code, reply = post_json(CFG[api[path.rsplit("/", 1)[1]]], data)
            except OSError as e:
                code, reply = 502, {"error": APP_NAME + " is not responding: %s" % e}
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/voltfloor":
            code, reply = set_volt_floor(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/avalon":
            code, reply = set_avalon(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/miner":
            code, reply = manage_miner(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/settings":
            code, reply = save_dash_settings(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/restore":
            code, reply = restore_backup(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/notify/weekly":
            code, reply = week_now()
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/payouts":
            code, reply = set_payout_watch(data)
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path in ("/api/notify/settings", "/api/notify/test"):
            code, reply = save_notify_settings(data) if path.endswith("settings") else notify_test()
            return self.send(code, json.dumps(reply).encode(), "application/json")
        if path == "/api/dash/round":
            code, reply = reset_round()
            return self.send(code, json.dumps(reply).encode(), "application/json")
        self.send(404, b'{"error":"not found"}', "application/json")


def main():
    S["history"] = load_json(HISTORY_PATH, [])[-2880:]
    S["daily"] = load_json(DAILY_PATH, {})
    S["round"] = load_json(ROUND_PATH, {})
    if not isinstance(S["round"], dict) or not isinstance(S["round"].get("miners"), dict):
        S["round"] = {}  # the first round starts with the first shares seen
    S["best_history"] = load_json(BEST_HISTORY_PATH, [])
    S["ever"] = load_json(EVER_PATH, {})
    if not isinstance(S["ever"], dict):
        S["ever"] = {}
    for h in S["best_history"]:  # the first start after the update: each miner's best day of the last 60
        for name, v in ((h.get("miners") if isinstance(h, dict) else None) or {}).items():
            if isinstance(v, (int, float)) and v > (S["ever"].get(name) or 0):
                S["ever"][name] = v
    S["work"] = load_json(WORK_PATH, {})
    S["week"] = load_json(WEEK_PATH, {})
    if not isinstance(S["week"], dict) or not isinstance(S["week"].get("miners", {}), dict):
        S["week"] = {}
    S["temps"] = load_json(TEMPS_PATH, {})
    for ip, last_ok in load_json(KNOWN_PATH, {}).items():
        if isinstance(last_ok, (int, float)) and time.time() - last_ok < STALE_MINER_S:
            S["miners"].setdefault(ip, {"ip": ip, "fails": 0, "first_seen": time.time(), "last_ok": last_ok})
    if "since" not in S["daily"]:
        S["daily"] = {}  # an early version without a start time: start today's board fresh
    saved = load_json(BLOCKS_PATH, [])
    have_log = os.path.exists(CFG["bitcoin_log"])  # only when the node's folder is mounted (not in the Umbrel app)
    if have_log:
        for line in read_tail_lines(CFG["bitcoin_log"], 4 * 1024 * 1024):
            on_node_line(line, False)
    blocks = {b["hash"]: b for b in S["blocks"]}
    blocks.update({b["hash"]: b for b in saved})  # saved blocks keep their live switch timings
    S["blocks"] = sorted(blocks.values(), key=lambda b: b["height"], reverse=True)[:50]
    S["tip"] = S["blocks"][0] if S["blocks"] else None
    # new blocks: the node's ZMQ feed if there is one, else its log, else asking it every second
    if CFG["zmq_hashblock"]:
        try:
            on_new_tip(rpc("getbestblockhash"), now_ms(), live=False)  # catch up with blocks found while we were down
        except Exception as e:
            print("node not answering yet:", e, flush=True)
        feed = (zmq_loop, (CFG["zmq_hashblock"],))
    elif have_log:
        feed = (tail, (CFG["bitcoin_log"], on_node_line))
    else:
        feed = (tip_poll_loop, ())
    loops = [feed, (poll_loop, ()), (history_loop, ()), (state_push_loop, ()),
             (solo45_loop, ()), (braiins_work_loop, ()), (node_loop, ()), (notify_loop, ()), (payouts_loop, ())]
    if CFG["ckpool_log"] and os.path.exists(CFG["ckpool_log"]):  # a ckpool-based pool (like Go Brrr) on this Umbrel
        print("reading the ckpool log for Go Brrr timings...", flush=True)
        try:
            with open(CFG["ckpool_log"], "r", errors="replace") as f:
                for line in f:
                    on_ck_line(line.rstrip("\n"), False)
        except OSError as e:
            print("ckpool log:", e, flush=True)
        loops.append((tail, (CFG["ckpool_log"], on_ck_line)))
    for target, args in loops:
        threading.Thread(target=target, args=args, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", CFG["port"]), Handler)
    srv.daemon_threads = True
    # Docker's stop signal (an app update or restart): save and exit, instead of being killed at the end of the
    # grace period (as a container's first process this one ignores signals it has no handler for).
    # shutdown() waits for serve_forever to return, so it can't run in this thread, where serve_forever is.
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    print("Solo Mining Dashboard on port %d" % CFG["port"], flush=True)
    srv.serve_forever()
    save_all()
    print("stopped", flush=True)


if __name__ == "__main__":
    main()
