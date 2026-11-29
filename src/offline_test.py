#!/usr/bin/env python3
"""Checks that need no Bitcoin node: run inside the published image on every platform it's built for
(GitHub runs this on real ARM hardware for each release). python offline_test.py -> exit code 0 if all pass.

selftest.py is the full test and needs a live node; this one covers what can be checked without one:
hashing, merkle trees, jobs and blocks, the template policy, vardiff, share credit, the pool's API, share
checks, connection limits, payout switch and stopping, and that every module and the time zone data load on
this platform. It also times the heaviest step (checking a full template).
"""
import asyncio
import hashlib
import io
import json
import os
import platform
import random
import struct
import sys
import tempfile
import time
import types

os.environ.setdefault("SOLO45_DATA_DIR", tempfile.mkdtemp(prefix="solo45-offline-"))
os.environ.setdefault("SOLO45_DASH_DATA", tempfile.mkdtemp(prefix="solo45-dash-"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pool as P  # noqa: E402
import policy  # noqa: E402
import logging  # noqa: E402
P.log.addHandler(logging.NullHandler())  # the pool's log lines (rejected test shares...) aren't test output
import stallguard  # noqa: E402,F401
import zmqsub  # noqa: E402,F401

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print("%s  %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


print("platform: %s %s, Python %s" % (platform.system(), platform.machine(), platform.python_version()))

# 1. hashing: the genesis block header must hash to the genesis block
genesis = bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27a"
                        "c72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
check("genesis header hash", P.sha256d(genesis)[::-1].hex()
      == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")


# 2. merkle branch against a naive tree, 1 to 39 transactions
def naive_root(hashes):
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


rng = random.Random(45)
bad = 0
for n in range(1, 40):
    txids = [rng.randbytes(32) for _ in range(n)]
    cb = rng.randbytes(32)
    root = cb
    for h in P.merkle_branch(txids):
        root = dsha(root + h)
    bad += root != naive_root([cb] + txids)
check("merkle branch vs naive tree", bad == 0, "(39 sizes)")


# 3. transactions, a template, jobs sharing transaction memory, and the block they build
def raw_tx(outputs, witness=None):
    tx = struct.pack("<I", 2) + (b"\x00\x01" if witness else b"") + b"\x01" + rng.randbytes(32) + b"\x00\x00\x00\x00" + b"\x00" + b"\xff" * 4
    tx += bytes([len(outputs)]) + b"".join(struct.pack("<q", 1000) + bytes([len(s)]) + s for s in outputs)
    if witness:
        tx += bytes([len(witness)]) + b"".join(bytes([len(w)]) + w for w in witness)
    return tx + bytes(4)


def tx_entry(raw, fee, depends=()):
    txid = dsha(raw)[::-1].hex()  # no witness here, so txid == wtxid
    return {"data": raw.hex(), "txid": txid, "hash": txid, "fee": fee, "weight": len(raw) * 4, "depends": list(depends)}


p2wpkh = b"\x00\x14" + bytes(20)
leaf = bytes([0x20]) + bytes(32) + b"\xac" + b"\x00\x63" + b"\x03ord" + b"\x51" + b"\x05hello" + b"\x68"
txs = []
for i in range(3000):
    if i % 10 == 0:
        t = tx_entry(raw_tx([p2wpkh], [bytes(64), leaf, b"\xc0" + bytes(32)]), 2000)  # an inscription
    else:
        t = tx_entry(raw_tx([p2wpkh, p2wpkh]), 150 + i % 3000)
    txs.append(t)
tpl = {"height": 900000, "previousblockhash": "00" * 32, "version": 0x20000000, "bits": "1d00ffff", "curtime": int(time.time()),
       "mintime": int(time.time()) - 600, "coinbasevalue": 312500000 + sum(t["fee"] for t in txs), "transactions": txs}
tpl["default_witness_commitment"] = policy.witness_commitment(txs).hex()

cfg = policy.load_config({"mode": "filter", "rules": {"minfee": {"on": True, "watch": True, "sat_vb": 10}}})
t0 = time.perf_counter()
rep = policy.evaluate(tpl, cfg)
t_eval = (time.perf_counter() - t0) * 1000
check("policy finds the inscriptions", rep["skipped"] == 300 and rep["by_rule"].get("inscriptions", {}).get("txs") == 300,
      "(skipped %d)" % rep["skipped"])
check("policy watch rule only counts", rep["watched"] > 0 and not set(rep["watch"]) & set(rep["skip"]), "(watched %d)" % rep["watched"])
ftpl = policy.apply(tpl, rep)
cache = {}
t0 = time.perf_counter()
job_a = P.Job("a", tpl, b"/Solo45/", cache)
job_b = P.Job("b", ftpl, b"/Solo45/", cache)
t_job = (time.perf_counter() - t0) * 1000
ids = {id(x) for x in job_a.tx_data}
check("jobs share transaction memory", all(id(x) in ids for x in job_b.tx_data), "(%d txs)" % len(job_b.tx_data))
spk = b"\x00\x14" + bytes(20)
coinbase = job_b.coinb1 + bytes(P.EN1_SIZE + P.EN2_SIZE) + job_b.coinb2(spk)
header = job_b.header(coinbase, job_b.version, job_b.curtime, 0)
block = job_b.block(header, coinbase)
root = naive_root([dsha(coinbase)] + [bytes.fromhex(t["txid"])[::-1] for t in ftpl["transactions"]])
check("block header commits to the right merkle root", header[36:68] == root and block[:80] == header,
      "(%d txs, %.2f MB block)" % (len(ftpl["transactions"]), len(block) / 1e6))

# 4. vardiff: windows, band, two windows must agree, big jumps at once
def vd_worker(diff=1000.0):
    return types.SimpleNamespace(diff=diff, vd_pending=None, override=lambda: {"share_seconds": 15},
                                 pool=types.SimpleNamespace(cfg={"share_seconds": 5, "min_diff": 1}))


def vd(count, elapsed, w=None):
    w = w or vd_worker()
    w.vd_start, w.vd_count, w.vd_work = 100.0, count, count * w.diff
    return P.Worker.vardiff(w, 100.0 + elapsed)


_up = vd_worker()
check("vardiff rules", vd(40, 450) is None and [vd(40, 200, _up), vd(40, 200, _up)] == [None, 3000]
      and vd(40, 100) == 6000 and vd(0, 185) == 250)

# 5. share credit follows the difficulty the miner really used
sw = types.SimpleNamespace(diff=1000.0, job_diff={"old": 8000.0}, switches_at_once=False)
check("share credit", [P.Worker.share_credit(sw, "old", 9000.0), P.Worker.share_credit(sw, "old", 1500.0)] == [8000.0, 1000.0])

# 6. the dashboard's module and the time zones; the AI assistant is gone (0.1.50)
from zoneinfo import ZoneInfo  # noqa: E402
try:
    check("time zone data", ZoneInfo("America/Chicago").key == "America/Chicago")
except Exception as e:
    check("time zone data", False, "(%s)" % e)
import server  # noqa: E402,F401
_src = open(os.path.join(os.path.dirname(os.path.abspath(server.__file__)), "server.py")).read()
check("no AI assistant left: no module, no routes, no settings",
      not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(server.__file__)), "ai.py"))
      and "/api/ai/" not in _src and "import ai" not in _src and "ai" not in server.CFG)

# 7. policy details: the quick multisig look, fee packages, and the watch part done after the job
taproot_ae = b"\x51\x20" + bytes(31) + b"\xae"
multisig = b"\x51\x21" + b"\x02" + bytes(32) + b"\x21" + b"\x03" + bytes(32) + b"\x52\xae"
check("bare multisig vs taproot key ending in 0xae", policy.is_bare_multisig(multisig) and not policy.is_bare_multisig(taproot_ae))
fee_txs = [{"fee": 100, "weight": 800}, {"fee": 5000, "weight": 800, "depends": [1]}, {"fee": 100, "weight": 800}]
check("fee rule: child pays for parent, a lone low fee is low", policy.low_fee(fee_txs, {0, 1, 2}, 10) == {2})
split = policy.add_watch(policy.evaluate(tpl, cfg, watch=False), tpl, cfg)
check("watch part after the job gives the same report", split == rep)

# 8. the pool without a node: its API, shares, connection limits, payout switch and stopping


class FakeWriter:
    def __init__(self, ip):
        self.ip, self.out, self.closed = ip, bytearray(), False

    def get_extra_info(self, key):
        return (self.ip, 40000) if key == "peername" else None

    def write(self, b):
        self.out += b

    async def drain(self):
        pass

    def close(self):
        self.closed = True


def pool_cfg():
    return dict(P.DEFAULTS, rpc_url="http://127.0.0.1:1/", rpc_cookie="/nonexistent")


async def pool_tests():
    pool = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-pool-"))

    async def api(raw, ip="10.0.0.5"):
        r = asyncio.StreamReader()
        r.feed_data(raw)
        r.feed_eof()
        w = FakeWriter(ip)
        await pool.serve_api(r, w)
        return bytes(w.out)

    os.environ["SOLO45_API_TOKEN"] = "t0ken"
    no_token = await api(b"GET /api HTTP/1.1\r\n\r\n")
    with_token = await api(b"GET /api HTTP/1.1\r\nX-Solo45-Token: t0ken\r\n\r\n")
    garbage = await api(b"POST /api/settings HTTP/1.1\r\nX-Solo45-Token: t0ken\r\nContent-Length: abc\r\n\r\n")
    body = json.dumps({"force_default_address": False}).encode()
    switch = await api(b"POST /api/settings HTTP/1.1\r\nX-Solo45-Token: t0ken\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    switched_off = not pool.force_default()
    del os.environ["SOLO45_API_TOKEN"]
    check("pool API: reads need the token, no CORS, bad requests get 400",
          no_token.startswith(b"HTTP/1.1 403") and with_token.startswith(b"HTTP/1.1 200")
          and b"Access-Control" not in with_token and garbage.startswith(b"HTTP/1.1 400"),
          "(%s / %s / %s)" % (no_token[:12], with_token[:12], garbage[:12]))
    # without a token set, only the machine itself may use it
    lan, v4, v6 = [await api(b"GET /api HTTP/1.1\r\n\r\n", ip=ip) for ip in ("10.0.0.5", "127.0.0.1", "::1")]
    check("pool API without a token: this machine only", lan.startswith(b"HTTP/1.1 403")
          and v4.startswith(b"HTTP/1.1 200") and v6.startswith(b"HTTP/1.1 200"), "(%s / %s / %s)" % (lan[:12], v4[:12], v6[:12]))

    # the node's check of refresh jobs spaces out when it's slow (a Raspberry Pi); the dashboard gets the numbers
    every = [pool.check_every_s()]
    pool.check_times.extend([27] * 5)
    every.append(pool.check_every_s())
    pool.check_times.extend([1000] * 20)
    every.append(pool.check_every_s())
    pool.build_times.extend([150, 140, 160])
    timing = pool.snapshot()["pool"]["timing"]
    check("block checks space out on a slow machine, timings reported", every == [10.0, 10.0, 60.0]
          and timing["check_ms"] == 1000 and timing["build_ms"] == 150, "(%s, %s)" % (every, timing))

    # "Always pay my address": on for a new install, off stays off, and an address must be set for it to apply
    old_dir = tempfile.mkdtemp(prefix="solo45-old-")
    with open(os.path.join(old_dir, "state.json"), "w") as f:
        f.write("{}")
    new_install_on = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-new-")).force_default()
    older_off = not P.Pool(pool_cfg(), data_dir=old_dir).force_default()
    spk_a, spk_b = b"\x00\x14" + b"\xaa" * 20, b"\x00\x14" + b"\xbb" * 20
    pool.spk_cache["bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"] = spk_b
    pool.state["settings"]["force_default_address"] = True
    before_setup = await pool.payout_for("bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.rig")  # switch on, but no payout address yet: the username's works
    pool.cfg["default_address"], pool.default_spk = "bc1qtestaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", spk_a
    on = await pool.payout_for("bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.rig")
    pool.state["settings"]["force_default_address"] = False
    off = await pool.payout_for("bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.rig")
    check("payout switch", switch.startswith(b"HTTP/1.1 200") and switched_off and new_install_on and older_off
          and before_setup == ("bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", spk_b) and on == ("bc1qtestaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", spk_a) and off == ("bc1qtestbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", spk_b),
          "(%s %s %s %s %s)" % (switched_off, new_install_on, older_off, on[0], off[0]))

    # shares: junk that fails the difficulty check isn't remembered; a block share is never called stale
    job = P.Job("j1", tpl, b"/Solo45/", {})
    pool.jobs[job.id], pool.job, pool.tip = job, job, job.prev_hex
    w = P.Worker(pool, asyncio.StreamReader(), FakeWriter("10.0.0.7"))
    w.authorized, w.spk, w.name = True, spk_a, "rig"
    w.job_diff[job.id] = w.diff = 1e6

    def share(nonce):
        return ["rig", job.id, "00" * 8, "%08x" % job.curtime, "%08x" % nonce]

    rejected = 0
    for nonce in range(50):
        try:
            await w.submit(share(nonce))
        except P.StratumError:
            rejected += 1
    after_junk = len(job.seen)
    w.job_diff[job.id] = w.diff = 1e-12
    accepted = await w.submit(share(1000))
    try:
        await w.submit(share(1000))
        duplicate = False
    except P.StratumError as e:
        duplicate = e.code == 22
    calls = []

    async def found(*a):
        calls.append(a)
    pool.found_block, job.target, pool.tip = found, 2 ** 256 - 1, "ff" * 32  # every share a block, on an old tip
    block_ok = await w.submit(share(2000))
    check("shares: low-difficulty ones not remembered, duplicates caught, block shares never stale",
          rejected == 50 and after_junk == 0 and accepted is True and duplicate and block_ok is True and len(calls) == 1,
          "(%d rejected, %d remembered, dup %s, block %s)" % (rejected, after_junk, duplicate, block_ok))
    check("the pool remembers the block of a miner's latest share", w.snapshot(time.time())["last_height"] == job.height)

    # connection limits: over the per-address cap is closed at once; a quiet unauthorized connection times out
    pool.conns["10.0.0.9"] = pool.cfg["max_conns_per_ip"]
    capped = FakeWriter("10.0.0.9")
    await pool.serve_stratum(asyncio.StreamReader(), capped)
    idle = P.Worker(pool, asyncio.StreamReader(), FakeWriter("10.0.0.10"))
    idle.connected -= P.AUTH_WINDOW_S + 5
    t0 = time.time()
    await idle.run()
    check("stratum connection limits", capped.closed and pool.conns["10.0.0.9"] == pool.cfg["max_conns_per_ip"]
          and time.time() - t0 < 2, "(idle connection closed after %.1f s)" % (time.time() - t0))

    # stopping (Docker's stop signal) keeps the state
    pool.state["accepted_total"] = 4545
    await pool.stop()
    with open(pool.state_path) as f:
        check("stop saves the state", json.load(f)["accepted_total"] == 4545)


asyncio.run(pool_tests())
server.save_all()
check("dashboard saves everything on the way out", all(os.path.exists(p) for p in (
    server.HISTORY_PATH, server.TEMPS_PATH, server.DAILY_PATH, server.WORK_PATH, server.BLOCKS_PATH)))
import queue  # noqa: E402
stuck = queue.Queue(maxsize=20)  # a closed tab behind the Umbrel proxy: connected, but never reads
server.subscribers.add(stuck)
for _ in range(25):
    server.broadcast("state", {"n": 1})
check("a viewer that stops reading is dropped, not queued for forever", stuck not in server.subscribers and stuck.qsize() == 20)
r1, r2, r3 = {"asic_errors": 100, "uptime": 2000}, {"asic_errors": 160, "uptime": 2180}, {"asic_errors": 5, "uptime": 10}
server.track_error_rate("test", r1, 1000.0)
server.track_error_rate("test", r2, 1180.0)  # 60 more errors in 3 minutes
server.track_error_rate("test", r3, 1200.0)  # uptime went down: the miner restarted
check("tuning report: chip errors per minute", r1["errors_per_min"] is None and r2["errors_per_min"] == 20.0
      and r3["errors_per_min"] is None, "(%s %s %s)" % (r1.get("errors_per_min"), r2.get("errors_per_min"), r3.get("errors_per_min")))
import urllib.error  # noqa: E402
_real_http = server.http_json


def _fake_http(url, timeout=3, headers=None):
    if url.endswith("/v2/miner/status"):
        return {"ok": True, "data": {"current_hashrate": 3.08e12, "temp_board": 48.1, "temp_vcore": 74.5,
                                     "power_consumption": 33.0, "fan_target_speed": 76, "bestDiff": 1441558099,
                                     "bestSessionDiff": 94421, "shares_accepted": 25, "shares_rejected": 0,
                                     "pool_url": "192.168.1.5", "pool_port": 3333, "pool_worker": "bc1qtest.ThorX1",
                                     "isUsingFallbackStratum": False, "frequency": 460, "coreVoltage": 101,
                                     "chips": [{"temperature": 52.2, "hardware_errors": 7}]}}
    if url.endswith("/v2/device/info"):
        return {"ok": True, "data": {"device_model": "THOR X1", "chip_type": "BM1373", "firmware_version": "1.0.5"}}
    if url.endswith("/v2/device/status"):
        return {"ok": True, "data": {"uptime_seconds": 600, "wifi_rssi": -60}}
    raise urllib.error.HTTPError(url, 404, "Not Found", None, None)  # not AxeOS


def _no_cgminer(*a, **k):
    raise ConnectionRefusedError()  # nothing listens on 4028


_real_cgminer = server.cgminer
server.http_json, server.cgminer = _fake_http, _no_cgminer
server.kind_cache.pop("10.9.9.9", None)
_t = server.poll_one("10.9.9.9")  # AxeOS 404, no Braiins API on 4028, then Thor OS answers
server.http_json, server.cgminer = _real_http, _real_cgminer
check("Hammer Thor X1 is read like a Bitaxe", _t["kind"] == "thor" and _t["name"] == "ThorX1"
      and _t["model"] == "Hammer Thor X1" and abs(_t["ths"] - 3.08) < 1e-9 and _t["temp"] == 52.2
      and _t["temp2"] == 74.5 and _t["power"] == 33.0 and _t["core_mv"] == 1010 and _t["hw_errors"] == 7
      and _t["uptime"] >= 600 and server.kind_cache.get("10.9.9.9") == "thor", str({k: _t.get(k) for k in ("kind", "name", "model", "ths", "temp")}))
check("an offline miner isn't asked in every miner language",
      server.unreachable(urllib.error.URLError(TimeoutError())) and not server.unreachable(urllib.error.HTTPError("u", 404, "x", None, None)))
_mara = {
    "summary": {"STATUS": [{"Description": "kaonsu-old-api 1.0.0"}],
                "SUMMARY": [{"GHS 5s": 100055.5, "GHS 30m": 100077.5, "Accepted": 8, "Rejected": 0, "Elapsed": 1649,
                             "Best Share": 3290000, "Hardware Errors": 0}]},
    "stats": {"STATS": [{"BMMiner": "MaraFW rel 3.12_401", "Model": "Antminer S19k Pro"},
                        {"temp_chip1": "49-58", "temp_chip2": "49-56", "temp_chip3": "0-0-0-0", "temp_pcb1": "44-53", "temp_pcb2": "44-51"}]},
    "pools": {"POOLS": [{"URL": "stratum+tcp://192.168.1.5:3333", "Status": "Alive", "Priority": 0, "User": "bc1qtest.S19KPro",
                         "Stratum Active": False, "Getworks": 6},
                        {"URL": "stratum+tcp://solo.example.com:3333", "Status": "Dead", "Priority": 1, "User": "x.y"}]},
}
_braiins_summary = {"STATUS": [{"Description": "BOSer"}], "SUMMARY": [{"MHS 5s": 1.2e8}]}
server.cgminer = lambda ip, cmd, timeout=3: (_mara if ip == "10.9.9.10" else {"summary": _braiins_summary})[cmd]
server.http_json = _fake_http
server.kind_cache.pop("10.9.9.10", None)
_m = server.poll_one("10.9.9.10")  # AxeOS 404, then MARA answers
_not_mara = None
try:
    server.poll_mara("10.9.9.11")
except ValueError:
    _not_mara = True
server.http_json, server.cgminer = _real_http, _real_cgminer
check("MARA firmware is read in TH/s with its name, pool and temperatures", _m["kind"] == "mara" and _m["name"] == "S19KPro"
      and abs(_m["ths"] - 100.0555) < 1e-6 and abs(_m["ths_long"] - 100.0775) < 1e-6 and _m["temp"] == 58 and _m["temp2"] == 53
      and _m["pool"] == "Solo45" and _m["on_fallback"] is False and _m["power"] is None and _not_mara,
      str({k: _m.get(k) for k in ("kind", "name", "ths", "temp", "temp2", "pool")}))
_s17 = {
    "version": {"VERSION": [{"BMMiner": "1.0.0", "API": "3.1", "Miner": "19.10.1.3", "Type": "Antminer S17 Pro"}]},
    "summary": {"STATUS": [{"Description": "cgminer 1.0.0"}],
                "SUMMARY": [{"GHS 5s": "38537.88", "GHS av": 46111.62, "GHS 30m": 46111.62, "Accepted": 58, "Rejected": 0,
                             "Elapsed": 82, "Best Share": 378593, "Hardware Errors": 0}]},
    "stats": {"STATS": [{"Type": "Antminer S17 Pro"}, {"temp_chip1": "49-52-45-49", "temp_chip2": "50-53-46-48", "temp_pcb1": "31-40-29-37", "fan1": 5400}]},
    "pools": {"POOLS": [{"URL": "stratum+tcp://192.168.1.5:3333", "Status": "Alive", "Priority": 0, "User": "bc1qtest.S17Pro",
                         "Stratum Active": True, "Last Share Time": "0:00:01", "Getworks": 3}]},
}
_bos = {"version": {"VERSION": [{"API": "3.7", "BOSer": "boser-buildroot"}]}, "summary": _braiins_summary}
server.cgminer = lambda ip, cmd, timeout=3: (_s17 if ip == "10.9.9.14" else _bos)[cmd]
server.http_json = _fake_http
server.kind_cache.pop("10.9.9.14", None)
_b = server.poll_one("10.9.9.14")
_not_stock = None
try:
    server.poll_bitmain("10.9.9.15")
except ValueError:
    _not_stock = True
server.http_json, server.cgminer = _real_http, _real_cgminer
check("stock Bitmain firmware is read in TH/s, text values and all", _b["kind"] == "bitmain" and _b["name"] == "S17Pro"
      and abs(_b["ths"] - 38.53788) < 1e-6 and abs(_b["ths_long"] - 46.11162) < 1e-6 and _b["temp"] == 53 and _b["temp2"] == 40
      and _b["pool"] == "Solo45" and _not_stock, str({k: _b.get(k) for k in ("kind", "name", "ths", "temp", "temp2", "pool")}))
_nano = {
    "version": {"VERSION": [{"CGMiner": "4.11.1", "API": "3.7", "PROD": "Avalon Nano3s", "MODEL": "Nano3s",
                             "LVERSION": "25061101_97e23a6"}]},
    "summary": {"STATUS": [{"Description": "cgminer 4.11.1"}],
                "SUMMARY": [{"Elapsed": 98, "MHS 5s": 5403736.65, "MHS 1m": 5198028.64, "MHS 15m": 5084020.0,
                             "Accepted": 11, "Rejected": 0, "Hardware Errors": 0, "Best Share": 92195, "Found Blocks": 0}]},
    "pools": {"POOLS": [{"URL": "stratum+tcp://192.168.1.5:3333", "Status": "Alive", "Priority": 0, "User": "bc1qtest.Nano3S",
                         "Stratum Active": True, "Last Share Time": 1794433885, "Getworks": 5}]},
    "estats": {"STATS": [{"STATS": 0, "ID": "AVALON0", "MM ID0": "Ver[Nano3s-25061101] ITemp[-273] OTemp[71] TMax[90] TAvg[86] "
                          "TarT[90] Fan1[1220] FanR[28%] PS[0 0 27470 4 0 3652 130] WORKMODE[2] MPO[133] "
                          "PVT_T0[ 83  84  87  86  88  86  84  84  90  88  87  83] "
                          "PVT_V0[309 307 308 304 303 303 308 308 304 302 304 307]"}]},
}
server.cgminer = lambda ip, cmd, timeout=3: (_nano if ip == "10.9.9.16" else _bos)[cmd]
server.http_json = _fake_http
server.kind_cache.pop("10.9.9.16", None)
_a = server.poll_one("10.9.9.16")
_not_avalon = None
try:
    server.poll_avalon("10.9.9.17")
except ValueError:
    _not_avalon = True
server.http_json, server.cgminer = _real_http, _real_cgminer
_a_ok = server.miner_status(dict(_a, ok=True, last_share=None), None)
_a_hot = server.miner_status(dict(_a, ok=True, last_share=None, temp=96), None)
_a_hotchip = server.miner_status(dict(_a, ok=True, last_share=None, temp_max=106), None)
check("Canaan Avalon (Nano 3S) is read as Avalon, with chip temp, watts, fan and mode from estats",
      _a["kind"] == "avalon" and _a["name"] == "Nano3S" and _a["model"] == "Avalon Nano 3S" and abs(_a["ths"] - 5.19802864) < 1e-6
      and _a["temp"] == 86 and _a["temp_max"] == 90 and _a["temp2"] == 71 and _a["power"] == 133 and _a["fan"] == 28 and _a["mode"] == "High"
      and _a["pool"] == "Solo45" and _not_avalon and _a_ok[1] == "Hashing" and _a_hot[1] == "Running hot" and _a_hotchip[1] == "Running hot",
      str({k: _a.get(k) for k in ("kind", "name", "model", "ths", "temp", "temp2", "power", "fan", "mode", "pool")}) + str(_a_ok) + str(_a_hot))
_html = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), encoding="utf-8").read()
check("Avalon: each chip's temperature and voltage in order, shown as a grid on the Avalon card",
      isinstance(_a.get("chips"), list) and len(_a["chips"]) == 12 and _a["chips"][8] == {"t": 90, "mv": 304}
      and _a["chips"][0] == {"t": 83, "mv": 309}
      and server.avalon_per_chip({"PVT_T1": "50 x", "PVT_T0": "40 999"}, "PVT_T", -40, 150) == [40, None, 50, None]
      and 'id="${id}-chips"' in _html and "AV_CHIP_HOT" in _html,
      str(_a.get("chips")))
_sent = []
_send = lambda ip, key, value: (_sent.append((ip, key, value)) or (True, "ASC 0 set OK"))
_v_fan = server.set_avalon({"ip": "10.9.9.16", "fan": 30}, send=_send)
_v_saved = server.CFG.get("avalon_fan", {}).get("10.9.9.16")
_v_low = server.set_avalon({"ip": "10.9.9.16", "fan": 10}, send=_send)[0]
_v_notav = server.set_avalon({"ip": "10.9.9.17", "fan": 30}, send=_send)[0]
_v_mode = server.set_avalon({"ip": "10.9.9.16", "mode": 1}, send=_send)
_v_badmode = server.set_avalon({"ip": "10.9.9.16", "mode": 5}, send=_send)[0]
_v_refuse = server.set_avalon({"ip": "10.9.9.16", "fan": 40}, send=lambda ip, k, v: (False, "nope"))[0]
_v_kept = server.CFG.get("avalon_fan", {}).get("10.9.9.16")  # a refused change doesn't replace the saved one
_real_cmd = server.avalon_cmd
server.avalon_cmd = _send
_T = server.avalon_ctl["10.9.9.16"]["at"]
_n0 = len(_sent)
# fixed 30 %: after a restart the miner is back on its own auto fan (15 %), so 30 % is sent again, once a minute
_f1 = server.avalon_fan_control("10.9.9.16", 59, 15, now=_T + 61)
_f2 = server.avalon_fan_control("10.9.9.16", 59, 15, now=_T + 62)
_f3 = server.avalon_fan_control("10.9.9.16", 59, 60, now=_T + 130)   # faster than asked: left alone
_fixed_sent = _sent[_n0:]
# hold 72 °C: chips at 59 with the fan at 30 % -> less fan, step by step, down to the 15 % minimum; hot -> more
_v_t = server.set_avalon({"ip": "10.9.9.16", "target": 72}, send=_send)
_v_t_saved = (server.CFG.get("avalon_target", {}).get("10.9.9.16"), server.CFG.get("avalon_fan", {}).get("10.9.9.16"))
_v_t_bad = server.set_avalon({"ip": "10.9.9.16", "target": 90}, send=_send)[0]
_steps = [server.avalon_fan_control("10.9.9.16", tc, fn, now=_T + 1000 + 61 * i)
          for i, (tc, fn) in enumerate([(59, 30), (59, 20), (59, 15), (71, 15), (75, 15), (80, 20), (86, 30), (70, 100)])]
_v_auto = server.set_avalon({"ip": "10.9.9.16", "fan": "auto"}, send=_send)
_v_after_auto = (server.CFG.get("avalon_fan", {}).get("10.9.9.16"), server.CFG.get("avalon_target", {}).get("10.9.9.16"))
_v_idle = server.avalon_fan_control("10.9.9.16", 80, 15, now=_T + 5000)  # auto: the dashboard leaves the fan alone
server.avalon_cmd = _real_cmd
check("Avalon controls: auto / fixed 15-100% / hold 60-85 °C, work mode 0-2, only for Avalons; the fan choice is kept in force",
      _v_fan == (200, {"ok": True, "fan": 30}) and _v_saved == 30 and _v_low == 400 and _v_notav == 400
      and _v_mode == (200, {"ok": True, "mode": "Medium"}) and _v_badmode == 400 and _v_refuse == 502 and _v_kept == 30
      and _f1 == 30 and _f2 is None and _f3 is None and _fixed_sent == [("10.9.9.16", "fan-spd", 30)]
      and _v_t == (200, {"ok": True, "fan": "hold 72 °C"}) and _v_t_saved == (72, None) and _v_t_bad == 400
      and _steps == [20, 15, None, None, 20, 30, 100, 95]
      and _v_auto == (200, {"ok": True, "fan": "auto"}) and _v_after_auto == (None, None) and _v_idle is None
      and ("10.9.9.16", "fan-spd", -1) in _sent and ("10.9.9.16", "workmode", "set,1") in _sent,
      str([_v_fan, _v_saved, _v_low, _v_notav, _v_mode, _v_badmode, _v_refuse, _v_kept, _f1, _f2, _f3, _fixed_sent,
           _v_t, _v_t_saved, _v_t_bad, _steps, _v_auto, _v_after_auto, _v_idle]))
_ok = True
try:
    server.miner_status({"name": "x", "kind": "braiins", "temp": 50, "ths": 1, "last_share": "0:00:01", "ok": True}, None)
except Exception:
    _ok = False
check("a miner's text 'last share' can't break the page", _ok)
from concurrent.futures import ThreadPoolExecutor  # noqa: E402
_real = (server.miner_ips, server.poll_one, server.record)
_calls = []


def _slow_poll_one(ip):
    if ip == "10.9.9.20":
        time.sleep(3)  # an offline miner timing out
        raise TimeoutError("timed out")
    return {}


server.miner_ips = lambda: ["10.9.9.20", "10.9.9.21"]
server.poll_one = _slow_poll_one
server.record = lambda ip, r, e: _calls.append(ip)
_pool, _inflight = ThreadPoolExecutor(4), {}
_t0 = time.time()
_r1 = server.poll_round(_pool, _inflight, _t0)
_dt = time.time() - _t0
time.sleep(0.3)
_r2 = server.poll_round(_pool, _inflight, time.time())  # the slow one is still busy: only the other is asked again
_saved_m = dict(server.S["miners"])
server.S["miners"].clear()
server.S["miners"]["10.9.9.20"] = {"ok": False, "polled": time.time() - 10}
server.miner_ips = lambda: ["10.9.9.20"]
_r3 = server.poll_round(_pool, {}, time.time())  # offline and asked 10 s ago: rests
server.S["miners"]["10.9.9.20"]["polled"] = time.time() - 70
_r4 = server.poll_round(_pool, {}, time.time())  # a minute later: asked again
_pool.shutdown(wait=True)  # let the slow reads finish before putting the real functions back
server.S["miners"].clear()
server.S["miners"].update(_saved_m)
server.miner_ips, server.poll_one, server.record = _real
check("a slow or offline miner can't hold up the others' polling", _dt < 0.5 and set(_r1) == {"10.9.9.20", "10.9.9.21"}
      and _r2 == ["10.9.9.21"] and "10.9.9.21" in _calls, "(round took %.2f s, then %s)" % (_dt, _r2))
check("an offline miner is asked once a minute, not every poll", _r3 == [] and _r4 == ["10.9.9.20"])
_saved_m, _saved_d = dict(server.S["miners"]), server.S["daily"]
server.S["miners"].clear()
server.S["miners"]["10.9.9.30"] = {"ip": "10.9.9.30", "name": "S19KPro", "pool": "Harlo"}
server.S["miners"]["10.9.9.31"] = {"ip": "10.9.9.31", "name": "Bitaxe1", "pool": "Solo45"}
server.S["daily"] = {"date": "2026-11-10", "since": 1.0, "miners": {
    "S19KPro": {"best": 5e8, "at": 10.0, "hashes": 4e18}, "S19Kpro": {"best": 9e8, "at": 20.0, "hashes": 1e15},
    "10.9.9.30": {"best": 0, "at": None, "hashes": 2e14}, "Bitaxe1": {"best": 3e7, "at": 30.0, "hashes": 5e16}}}
with server.lock:
    _bt = server.best_today()
server.S["miners"].clear()
server.S["miners"].update(_saved_m)
server.S["daily"] = _saved_d
_rows = {r["name"]: r for r in _bt["miners"]}
_saved_cfg, _saved_m = list(server.CFG["miners"]), dict(server.S["miners"])
def _probe(ip):
    if ip == "192.168.7.20":
        return {"name": "NanoTest", "kind": "avalon", "model": "Avalon Nano 3S", "pool": "Other"}
    raise ValueError("not a miner")
_a1 = server.manage_miner({"action": "add", "ip": "192.168.7.20"}, probe=_probe)
_a2 = server.manage_miner({"action": "add", "ip": "192.168.7.20"}, probe=_probe)
_a3 = server.manage_miner({"action": "add", "ip": "192.168.7.21"}, probe=_probe)
_bad = [server.manage_miner({"action": "add", "ip": x}, probe=_probe)[0]
        for x in ("8.8.8.8", "192.168.7.255", "127.0.0.1", "192.168.7", "172.32.0.5", "<b>", "")]
_on_disk = json.load(open(server.CFG_PATH)).get("miners")
server.S["miners"]["192.168.7.20"] = {"ip": "192.168.7.20", "name": "NanoTest"}
_r1 = server.manage_miner({"action": "remove", "ip": "192.168.7.20"})
_r2 = server.manage_miner({"action": "remove", "ip": "192.168.7.20"})
_gone = "192.168.7.20" not in server.S["miners"] and json.load(open(server.CFG_PATH)).get("miners") == []
server.CFG["miners"] = _saved_cfg
server.S["miners"].clear()
server.S["miners"].update(_saved_m)
check("add a miner by IP: asked first, saved only if it answers, LAN addresses only, removable",
      _a1[0] == 200 and _a1[1]["name"] == "NanoTest" and _a2[1].get("already") and _a3[0] == 400
      and set(_bad) == {400} and _on_disk == ["192.168.7.20"] and _r1[0] == 200 and _r2[0] == 404 and _gone,
      "(%s %s %s %s)" % (_a1[0], _a3[0], _bad, _r1[0]))
check("a miner seen under another name or its IP for a moment gets one best-share row",
      sorted(_rows) == ["Bitaxe1", "S19KPro"] and _rows["S19KPro"]["best"] == 9e8 and _rows["S19KPro"]["at"] == 20.0
      and abs(_rows["S19KPro"]["typical"] - (4e18 + 1e15 + 2e14) / 2 ** 32) < 1, "(%s)" % sorted(_rows))
_saved = dict(server.S["miners"])
server.S["miners"].clear()
server.S["miners"]["10.9.9.12"] = {"ip": "10.9.9.12", "fails": 9, "first_seen": time.time() - 2 * 86400, "last_ok": time.time() - 2 * 86400}
server.S["miners"]["10.9.9.13"] = {"ip": "10.9.9.13", "fails": 0, "first_seen": time.time() - 2 * 86400, "last_ok": time.time() - 60}
_ips = server.miner_ips()
check("a miner gone for a day leaves the table, a working one stays", "10.9.9.12" not in _ips and "10.9.9.13" in _ips)
# v0.1.75: a miner switched off on purpose is "Resting": no banner or alert, not counted, cleared when it answers;
# a Bitaxe's found-block flag counts only when its best share since restart reaches the network difficulty
_now = time.time()
server.S["miners"].clear()
server.S["miners"]["10.9.9.40"] = {"ip": "10.9.9.40", "name": "S19Test", "kind": "braiins", "pool": "Solo45", "ok": False,
                                   "fails": 5, "first_seen": _now - 3600, "last_ok": _now - 600}
server.S["miners"]["10.9.9.41"] = {"ip": "10.9.9.41", "name": "AxeTest", "kind": "bitaxe", "pool": "Solo45", "ok": True,
                                   "fails": 0, "first_seen": _now - 3600, "last_ok": _now, "ths": 1.5,
                                   "block_found": True, "best_session": 5e6}
_saved_rest, _saved_nd = list(server.CFG["resting"]), server.S["netdiff"]
server.S["netdiff"] = 1.4e14
try:
    _c0 = server.notify_conditions(server.snapshot())
    _rs = server.manage_miner({"action": "rest", "ip": "10.9.9.40"})
    _s1 = server.snapshot()
    _m1 = {m["ip"]: m for m in _s1["miners"]}
    _c1 = server.notify_conditions(_s1)
    _disk = json.load(open(server.CFG_PATH)).get("resting")
    server.S["miners"]["10.9.9.40"].update(ok=True, fails=0, last_ok=time.time())
    _s2 = server.snapshot()
    _left = list(server.CFG["resting"])
    _rest_ok = ("offline:S19Test" in _c0 and _rs[0] == 200 and _m1["10.9.9.40"]["resting"]
                and _m1["10.9.9.40"]["status_text"] == "Resting" and "offline:S19Test" not in _c1
                and _s1["totals"]["count"] == 1 and _s1["totals"]["resting"] == ["S19Test"] and _disk == ["10.9.9.40"]
                and _left == [] and not {m["ip"]: m for m in _s2["miners"]}["10.9.9.40"]["resting"])
    _bf_ok = _m1["10.9.9.41"]["block_found"] is False
    server.S["miners"]["10.9.9.41"]["best_session"] = 2e14
    _bf_ok = _bf_ok and {m["ip"]: m for m in server.snapshot()["miners"]}["10.9.9.41"]["block_found"] is True
    _detail = "(%s %s %s %s)" % (_rs[0], _s1["totals"].get("resting"), _disk, _left)
except Exception as e:
    _rest_ok = _bf_ok = False
    _detail = "(%r)" % e
server.CFG["resting"] = _saved_rest
server.S["netdiff"] = _saved_nd
server.S["miners"].clear()
check("resting miner: no alert, not counted, saved, ends when it answers again", _rest_ok, _detail)
check("a Bitaxe's found-block flag needs a share as big as the network difficulty", _bf_ok)
# v0.1.76: weekly report, another coin, forget tuning history, Avalon fan tug-of-war, payouts
_saved_week, _saved_bh, _saved_daily, _saved_nd = server.S["week"], server.S["best_history"], server.S["daily"], server.S["netdiff"]
server.S["week"], server.S["netdiff"] = {}, 1.4e14
_t0 = time.time() - 3 * 86400
_ms = [{"name": "AxeA", "status": "ok", "ths": 1.8, "power": 30, "accepted": 100, "rejected": 1},
       {"name": "AxeB", "status": "offline", "ths": 0, "power": 0},
       {"name": "Rest", "status": "offline", "resting": True}]
with server.lock:
    server.track_week(_ms, _t0)
    _ms[0].update(accepted=160, rejected=2)
    server.track_week(_ms, _t0 + 30)
    _ms[0].update(accepted=10, rejected=0)  # restarted
    server.track_week(_ms, _t0 + 60)
    _ms[1].update(status="ok", ths=1.0, power=20)
    server.track_week(_ms, _t0 + 90)
    _w = server.S["week"]["miners"]
    server.S["best_history"] = [{"date": server.local_at(_t0).strftime("%Y-%m-%d"), "miners": {"AxeA": 5e8}}]
    server.S["daily"] = {"date": "2000-01-01", "since": 0, "miners": {}}
    _title, _body = server.week_report(_t0 + 3 * 86400)
_wk_ok = (_w["AxeA"]["n"] == 4 and _w["AxeA"]["up"] == 4 and _w["AxeA"]["acc"] == 70 and _w["AxeA"]["rej"] == 1
          and _w["AxeB"]["up"] == 1 and "Rest" not in _w and "AxeA: 1.80 TH/s, online 100%" in _body
          and "best 500.00 M" in _body and "AxeB" in _body and "weekly report" in _title)
check("weekly report: samples, restarts, resting miners left out, best share of the week", _wk_ok, "(%r)" % _body[:300])
_oc = [server.other_coin({"user": "bitcoincash:qpsjfuc0kk2rl87psshthfn8c4p8kml0lczcghr586.Bx"}),
       server.other_coin({"user": "qpsjfuc0kk2rl87psshthfn8c4p8kml0lczcghr586"}),
       server.other_coin({"user": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.Bx", "netdiff": 1.3e14}),
       server.other_coin({"user": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.Bx", "netdiff": 4e11}),
       server.other_coin({"user": "x", "netdiff": 1})]
check("another coin: a BCH username or a far lower network difficulty, not a placeholder job",
      _oc == ["BCH", "BCH", None, "another coin", None], "(%s)" % _oc)
_spk = server.cashaddr_script("bitcoincash:qpsjfuc0kk2rl87psshthfn8c4p8kml0lczcghr586")
_bad_addr = server.set_payout_watch.__code__ is not None and server.set_payout_watch({"bch": "notanaddress"})[0]
check("payouts: CashAddr to its P2PKH script, bad addresses refused", len(_spk) == 25 and _spk[:3].hex() == "76a914"
      and _spk[-2:].hex() == "88ac" and _bad_addr == 400)
_orig_hj = server.http_json
_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
server.http_json = lambda url, timeout=3, headers=None: [
    {"txid": "aa", "status": {"block_time": 1000}, "vin": [{"is_coinbase": True}], "vout": [{"scriptpubkey_address": _addr, "value": 5000}]},
    {"txid": "bb", "status": {"block_time": 900}, "vin": [{"prevout": {"scriptpubkey_address": _addr, "value": 7000}}],
     "vout": [{"scriptpubkey_address": "x", "value": 6000}, {"scriptpubkey_address": _addr, "value": 900}]},
    {"txid": "cc", "status": {}, "vin": [], "vout": [{"scriptpubkey_address": _addr, "value": 1}]}]
try:
    _rx = server.fetch_btc(_addr, {})
finally:
    server.http_json = _orig_hj
check("payouts: BTC payments net of the address's own inputs, coinbase marked, unconfirmed skipped",
      _rx == {"aa": [1000, 5000, True], "bb": [900, -6100, False]}, "(%s)" % _rx)
# Avalon: a fan changed from elsewhere twice within 15 min pauses this dashboard's control
_saved_tgt = dict(server.CFG.get("avalon_target") or {})
server.CFG["avalon_target"] = {"10.9.9.50": 72}
server.avalon_ctl.pop("10.9.9.50", None)
_sent = []
_orig_cmd = server.avalon_cmd
server.avalon_cmd = lambda ip, k, v, timeout=4: (_sent.append(v), (True, "ok"))[1]
try:
    _n0 = 10000.0
    server.avalon_fan_control("10.9.9.50", 75, 40, now=_n0)            # sets 45
    server.avalon_fan_control("10.9.9.50", 75, 60, now=_n0 + 70)       # someone set 60: noted, then steps
    _p1 = server.avalon_ctl["10.9.9.50"].get("paused_until", 0)
    server.avalon_fan_control("10.9.9.50", 75, 30, now=_n0 + 200)      # changed again: pause
    _p2 = server.avalon_ctl["10.9.9.50"].get("paused_until", 0)
    _r = server.avalon_fan_control("10.9.9.50", 75, 30, now=_n0 + 300)  # paused: nothing sent
finally:
    server.avalon_cmd = _orig_cmd
    server.CFG["avalon_target"] = _saved_tgt
    server.avalon_ctl.pop("10.9.9.50", None)
check("Avalon fan: changed from elsewhere twice, this dashboard steps back for 20-40 min",
      _p1 == 0 and _n0 + 200 + 1200 <= _p2 <= _n0 + 200 + 2400 and _r is None and len(_sent) == 2, "(%s %s %s)" % (_sent, _p1, _p2))
# forget tuning history
server.S["miners"]["10.9.9.60"] = {"ip": "10.9.9.60", "name": "AxeF", "kind": "bitaxe"}
server.tuning_history.extend([{"name": "AxeF", "at": 1}, {"name": "Other", "at": 2}])
server.volt_floors["AxeF"] = {"800": {"mv": 1200, "freq": 800}}
_fg = server.manage_miner({"action": "forget", "ip": "10.9.9.60"})
check("forget a replaced miner's tuning history and voltage floors, others kept",
      _fg[0] == 200 and _fg[1]["changes"] == 1 and _fg[1]["floors"] == 1 and "AxeF" not in server.volt_floors
      and any(e.get("name") == "Other" for e in server.tuning_history) and not any(e.get("name") == "AxeF" for e in server.tuning_history))
server.tuning_history[:] = [e for e in server.tuning_history if e.get("name") != "Other"]
server.S["miners"].pop("10.9.9.60", None)
server.S["week"], server.S["best_history"], server.S["daily"], server.S["netdiff"] = _saved_week, _saved_bh, _saved_daily, _saved_nd
server.S["miners"].clear()
server.S["miners"].update(_saved)
_workers = server.S["solo45"].get("workers")
server.S["solo45"]["workers"] = [{"name": "ThorX1", "connected": 0, "hashrate_1h": 3e12, "last_height": 969700}]
_e1 = server.miner_extras({"name": "ThorX1", "height": None, "power": 33}, time.time())
_e2 = server.miner_extras({"name": "ThorX1", "height": 969699, "power": 33}, time.time())
server.S["solo45"]["workers"] = _workers
check("a miner without its own block number shows the block of its latest share",
      _e1.get("height") == 969700 and _e1.get("height_src") == "pool" and "height" not in _e2)
server.braiins_wake.clear()
_tip_before = server.S["tip"]
server.add_block(999999, "ab" * 32, server.now_ms(), server.now_ms(), False)
_quiet = not server.braiins_wake.is_set()
server.add_block(999998, "cd" * 32, server.now_ms(), server.now_ms(), True)
check("a new block wakes the Braiins work-counter loop at once", _quiet and server.braiins_wake.is_set())
server.braiins_wake.clear()
server.S["tip"] = _tip_before
server.S["blocks"] = [b for b in server.S["blocks"] if b["hash"] not in ("ab" * 32, "cd" * 32)]
server.STRATUM_PORT = "3337"  # the official Umbrel app's port
check("miners on the app's stratum port count as Solo45", server.pool_name("192.168.1.5", 3337) == "Solo45"
      and server.pool_name("stratum+tcp://192.168.1.5", "3333") == "Solo45" and server.pool_name("10.0.0.2", 23334) == "Datum"
      and server.pool_name("solo.ckpool.org", 3337) == "solo.ckpool.org")
_app, _extra = server.APP_NAME, server.EXTRA_OWN_PORTS
server.APP_NAME, server.EXTRA_OWN_PORTS = "Solo45 Core", {"3999"}
check("an app's extra own ports count as its own pool, other schemes parse too (Solo45 Core app)",
      server.pool_name("stratum+tcp://192.168.1.5", "3999") == "Solo45 Core"
      and server.pool_name("192.168.1.5", server.STRATUM_PORT) == "Solo45 Core"
      and server.pool_name("stratum2+tcp://pool.example.com", "3336/9anr") == "pool.example.com"
      and server.named_page(b'Solo45 a .Solo45 Solo45x "__OWN_POOL__"') == b'Solo45 Core a .Solo45 Solo45x "Solo45 Core"')
check("the Rust pool's port is named Solo45 Core in the Solo45 app", server.pool_name("192.168.1.5", "3346") == "Solo45 Core"
      or "3346" not in server.CFG["pools"])
server.APP_NAME, server.EXTRA_OWN_PORTS = _app, _extra
check("the Solo45 app's own pages keep their text", server.named_page(b'Solo45 "__OWN_POOL__"') == b'Solo45 "Solo45"')
check("only 172.16-31 counts as a private pool address",
      server.pool_name("172.16.0.5", server.STRATUM_PORT) == "Solo45"
      and server.pool_name("172.31.1.1", server.STRATUM_PORT) == "Solo45"
      and server.pool_name("172.15.0.1", server.STRATUM_PORT) == "172.15.0.1"
      and server.pool_name("172.32.0.1", server.STRATUM_PORT) == "172.32.0.1")
check("a Braiins miner's limit is its scaled limit when it has one",
      server.live_power_limit({"PowerLimit": 2850, "DynamicPowerScaling": {"ScaledPowerLimit": 3450}}) == 3450
      and server.live_power_limit({"PowerLimit": 2850}) == 2850 and server.live_power_limit({}) is None
      # fixed settings (tuner off): Braiins sends a word, not a dict, and limit 0
      and server.live_power_limit({"PowerLimit": 0, "DynamicPowerScaling": "Disabled"}) is None
      and server.live_power_limit({"PowerLimit": 2250, "DynamicPowerScaling": "Disabled"}) == 2250)
feed_calls = []


def flaky_tip(bhash, seen, live=True):
    feed_calls.append(seen)
    if len(feed_calls) < 3:
        raise RuntimeError("node busy")


def dead_tip(bhash, seen, live=True):
    feed_calls.append(seen)
    raise RuntimeError("node down")


real_tip, real_sleep = server.on_new_tip, server.time.sleep
server.time.sleep = lambda s: None
try:
    server.on_new_tip = flaky_tip
    server.tip_from_feed("ab" * 32)
    retried = len(feed_calls) == 3 and len(set(feed_calls)) == 1
    feed_calls.clear()
    server.on_new_tip = dead_tip
    server.tip_from_feed("cd" * 32)  # must return, not raise: a raise would drop the ZMQ feed
    survived = len(feed_calls) == 4
finally:
    server.on_new_tip, server.time.sleep = real_tip, real_sleep
check("a node error on a new block retries and keeps the block feed up", retried and survived)
pages = [open(os.path.join(server.BASE, n), encoding="utf-8").read() for n in ("index.html", "odds.html")]
check("both pages load the collapse tabs", all('src="collapse.js"' in p for p in pages)
      and os.path.exists(os.path.join(server.STATIC_DIR, "collapse.js")))
if platform.system() == "Linux":
    check("memory release (malloc_trim) available", P.malloc_trim is not None and server.malloc_trim is not None)

async def empty_first_tests():
    pool = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-empty-"))
    pool.chain = "main"
    pool.state["settings"]["empty_hold_s"] = 0.3
    sent = []

    class FW:
        authorized, spk = True, None

        async def send_job(self, job, clean):
            sent.append((job.id, clean))
    pool.workers.add(FW()) if hasattr(pool.workers, "add") else pool.workers.append(FW())
    base = {"height": 970000, "previousblockhash": "11" * 32, "version": 0x20000000, "bits": "17022b8b",
            "curtime": 1790000000, "mintime": 1789990000, "coinbasevalue": 312505000, "transactions": []}
    hdr = {"hash": "22" * 32, "previousblockhash": "11" * 32, "height": 970000, "bits": "17022b8b", "mediantime": 1790000500}
    full = dict(base, height=970001, previousblockhash="22" * 32, coinbasevalue=312600000)
    fetched = []

    async def fake_call(method, *params, timeout=15):
        if method == "getblockheader":
            return hdr
        if method == "getblocktemplate":
            if params and params[0].get("mode") == "proposal":
                return None
            fetched.append(1)
            return full
        raise AssertionError(method)
    pool.call = fake_call
    await pool.update_template(clean=True, tpl=base)
    first = pool.job
    ok = await pool.empty_first("22" * 32, "test")
    ej = pool.job
    await pool.update_template(clean=True, tpl=full)  # the long-poll's full template, during the hold
    held = pool.job is ej and not fetched
    await asyncio.sleep(0.6)  # the hold ends: a fresh full template goes out
    fj = pool.job
    check("empty block first: coinbase-only work for the next block at once", ok and ej.empty and ej.height == 970001
          and ej.prev_hex == "22" * 32 and ej.value == 312500000 and not ej.tx_data and not ej.branch
          and ej.bits == 0x17022b8b and ej.curtime >= 1790000501 and ej.witness_commitment is None
          and ej.block(b"h" * 80, b"cb")[80:] == b"\x01cb", str((ok, ej.height, ej.value, len(ej.tx_data))))
    check("empty block first: the full template waits out the hold, then goes out as a clean job",
          held and fj is not ej and fj.value == 312600000 and not getattr(fj, "empty", False)
          and sent == [(first.id, True), (ej.id, True), (fj.id, True)], str(sent))
    check("empty block first: not for a new difficulty period", P.empty_template(dict(hdr, height=2015), 0x20000000) is None
          and P.empty_template(dict(hdr, height=839999), 0x20000000)["coinbasevalue"] == 312500000
          and P.empty_template(dict(hdr, height=1049999), 0x20000000)["coinbasevalue"] == 156250000)
    pool.chain = "test"
    check("empty block first: mainnet only", await pool.empty_first("44" * 32, "test") is False)

    # a routine refresh or the long-poll that sees the new block before the node's block signal still sends empty first
    pool2 = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-empty2-"))
    pool2.chain = "main"
    pool2.state["settings"]["empty_hold_s"] = 0.3
    sent.clear()
    fetched.clear()
    pool2.workers.add(FW()) if hasattr(pool2.workers, "add") else pool2.workers.append(FW())
    pool2.call = fake_call
    await pool2.update_template(clean=True, tpl=base)
    first2 = pool2.job
    await pool2.update_template(clean=True, tpl=full, source="long-poll")
    ej2 = pool2.job
    await asyncio.sleep(0.6)
    fj2 = pool2.job
    check("empty block first: also when a refresh or the long-poll spots the block first",
          getattr(ej2, "empty", False) and ej2.height == 970001 and fj2 is not ej2 and not getattr(fj2, "empty", False)
          and sent == [(first2.id, True), (ej2.id, True), (fj2.id, True)], str(sent))

    # the node rejecting the empty job ends the hold at once
    pool3 = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-empty3-"))
    pool3.chain = "main"
    pool3.state["settings"]["empty_hold_s"] = 5
    sent.clear()
    pool3.workers.add(FW()) if hasattr(pool3.workers, "add") else pool3.workers.append(FW())

    async def reject_call(method, *params, timeout=15):
        if method == "getblocktemplate" and params and params[0].get("mode") == "proposal":
            return "bad-cb" if getattr(pool3.job, "empty", False) else None  # the node rejects only the empty job
        return await fake_call(method, *params, timeout=timeout)
    pool3.call = reject_call
    await pool3.update_template(clean=True, tpl=base)
    t_start = time.time()
    await pool3.empty_first("22" * 32, "test")
    ej3 = pool3.job
    for _ in range(30):
        await asyncio.sleep(0.05)
        if pool3.job is not ej3:
            break
    check("empty block first: a rejected empty job ends the hold at once",
          pool3.job is not ej3 and not getattr(pool3.job, "empty", False) and time.time() - t_start < 3, str(sent))

    bad = [await pool2.set_settings({"empty_hold_s": v}) for v in (0, 41, "10", True, None)]
    good = await pool2.set_settings({"empty_hold_s": 25})
    check("empty block hold: 1 to 40 seconds only", all(s == 400 for s, _ in bad) and good[0] == 200
          and pool2.empty_hold_s() == 25.0, str([s for s, _ in bad] + [good[0]]))


asyncio.run(empty_first_tests())


async def release_0137_tests():
    # a settings backup brings back Empty block first and its hold time
    a = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-bk-"))
    a.state["settings"].update(empty_first=False, empty_hold_s=25.0, template_refresh_s=40.0)
    exp = json.loads(json.dumps(a.export_settings()))
    exp.pop("policy", None)  # its restore asks the node for a new template: covered by the selftest
    b = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-rs-"))
    code, rep = await b.restore_settings(exp)
    check("settings backup restores Empty block first and its hold time",
          code == 200 and rep["ok"] and b.empty_first_on() is False and b.empty_hold_s() == 25.0 and b.refresh_s() == 40.0,
          "(%s)" % "; ".join(rep["restored"] + rep["errors"]))

    # a found block whose submitblock call can't reach the node is sent again; the node's own verdict is not
    pool = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-sub-"))

    async def no_template(clean=False):
        pass
    pool.update_template = no_template
    P.SUBMIT_RETRY_S = 0.01
    job = types.SimpleNamespace(block=lambda header, coinbase: b"\x01" * 81, height=900000, value=312500000)
    miner = types.SimpleNamespace(name="BitaxeT", ip="10.0.0.5", address="bc1qtest")
    calls = []

    def flaky(method, *params, timeout=15):
        calls.append(method)
        if len(calls) < 3:
            raise ConnectionRefusedError("node not answering")
        return None
    pool.rpc.call = flaky
    await pool.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    retried = len(calls) == 3 and pool.state["blocks"][-1]["result"] is None
    calls.clear()

    def starting(method, *params, timeout=15):
        calls.append(method)
        if len(calls) < 2:
            raise P.RPCError({"code": -28, "message": "Verifying blocks..."})
        return None
    pool.rpc.call = starting
    await pool.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    warmup = len(calls) == 2 and pool.state["blocks"][-1]["result"] is None
    calls.clear()

    def verdict(method, *params, timeout=15):
        calls.append(method)
        raise P.RPCError({"code": -25, "message": "bad-prevblk"})
    pool.rpc.call = verdict
    await pool.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    once = len(calls) == 1 and "bad-prevblk" in str(pool.state["blocks"][-1]["result"])
    with open(os.path.join(pool.data_dir, "blocks_found.jsonl")) as f:
        lines = [json.loads(x) for x in f.read().splitlines()]
    # each block twice: saved before sending ("sending", with the block), then with the node's verdict
    saved = (len(lines) == 6 and [x["result"] for x in lines[::2]] == ["sending"] * 3
             and all(x.get("hex") == "01" * 81 for x in lines))
    check("a found block is sent again when the node can't be reached or is still starting, not after its verdict",
          retried and warmup and once and saved, "(retried %s, warmup %s, verdict once %s, saved %s)" % (retried, warmup, once, saved))
    calls.clear()

    def late(method, *params, timeout=15):  # the first try timed out on our side but reached the node
        calls.append(method)
        if len(calls) < 2:
            raise TimeoutError("timed out")
        if method == "getblock":
            return {"hash": params[0], "confirmations": 1}  # ... and the block is in the node's chain
        return "duplicate"
    pool.rpc.call = late
    await pool.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    dup_ok = calls.count("submitblock") == 2 and pool.state["blocks"][-1]["result"] is None  # + a getblock to ask
    pool.rpc.call = lambda method, *params, timeout=15: "duplicate"  # first try: the node's answer stands
    await pool.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    dup_first = pool.state["blocks"][-1]["result"] == "duplicate"
    pool.data_dir = pool.state_path = os.path.join(pool.data_dir, "missing", "dir")  # writes fail
    pool.rpc.call = lambda method, *params, timeout=15: None
    n_before = len(pool.state["blocks"])
    try:
        await pool.found_block(miner, job, b"\x22" * 80, b"", 1e15)  # a new block, so it is recorded on its own
        disk_ok = len(pool.state["blocks"]) == n_before + 1 and pool.state["blocks"][-1]["result"] is None
    except OSError:
        disk_ok = False
    check("a resent block the node already has counts as accepted; a failed disk write doesn't stop a block",
          dup_ok and dup_first and disk_ok, "(resent duplicate %s, first-try duplicate kept %s, disk %s)" % (dup_ok, dup_first, disk_ok))

    # the old cap was six tries; a node that is down for minutes must still get the block
    pool_r = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-retry-"))
    pool_r.update_template = no_template
    calls = []

    def many(method, *params, timeout=15):
        calls.append(method)
        if len(calls) < 8:
            raise ConnectionRefusedError("node not answering")
        return None
    pool_r.rpc.call = many
    await pool_r.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    check("a found block keeps being sent after six failures while the node is down",
          len(calls) == 8 and pool_r.state["blocks"][-1]["result"] is None, "(%d tries)" % len(calls))

    # past this block's height, with no such hash on the node, it can no longer count
    pool_s = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-stale-"))
    pool_s.update_template = no_template
    P.STALE_CHECK_AFTER_S = 0

    def ahead(method, *params, timeout=15):
        if method == "submitblock":
            raise ConnectionRefusedError("node not answering")
        if method == "getblockchaininfo":
            return {"blocks": 900002}
        if method == "getblock":
            raise P.RPCError({"code": -5, "message": "Block not found"})
        raise AssertionError(method)
    pool_s.rpc.call = ahead
    await pool_s.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    stale_ok = pool_s.state["blocks"][-1]["result"] == "stale"
    tries = {"n": 0}

    def racing(method, *params, timeout=15):
        if method == "submitblock":
            tries["n"] += 1
            if tries["n"] < 3:
                raise ConnectionRefusedError("node not answering")
            return None
        if method == "getblockchaininfo":
            return {"blocks": 900000}  # still this block's height: it can still be the one
        if method == "getblock":
            raise P.RPCError({"code": -5, "message": "Block not found"})
        raise AssertionError(method)
    pool_s.rpc.call = racing
    await pool_s.found_block(miner, job, b"\x11" * 80, b"", 1e15)
    P.STALE_CHECK_AFTER_S = 30.0
    check("a saved block stops once the chain is past it, and keeps going while that height is still open",
          stale_ok and tries["n"] == 3 and pool_s.state["blocks"][-1]["result"] is None,
          "(stale %s, same-height tries %s)" % (stale_ok, tries["n"]))

    # stopping mid-retry leaves a pending line; the next start is what sends it
    pool_k = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-stopblock-"))
    pool_k.update_template = no_template
    P.SUBMIT_RETRY_S = 5

    async def stopper():
        await asyncio.sleep(0.05)
        pool_k.stopping = True
    asyncio.get_running_loop().create_task(stopper())
    await pool_k.found_block(miner, job, b"\x00" * 80, b"", 1e15)
    P.SUBMIT_RETRY_S = 0.01
    left = pool_k.pending_found_blocks()
    pool_k.stopping = False
    sent = []

    def ok_submit(method, *params, timeout=15):
        if method != "submitblock":
            raise AssertionError(method)
        sent.append(params[0])
        return None
    pool_k.rpc.call = ok_submit
    await pool_k.replay_found_blocks()
    check("stopping leaves a found block saved, and the next start sends it",
          len(left) == 1 and left[0]["result"].startswith("error:") and sent == ["01" * 81]
          and pool_k.state["blocks"][-1]["result"] is None, "(%s, sent %d)" % (left[0]["result"] if left else None, len(sent)))

    pool_p = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-replay-"))
    pool_p.update_template = no_template
    saved_blocks = [
        {"hash": "aa" * 32, "hex": "aa", "result": None, "height": 1, "at": 1, "worker": "old"},
        {"hash": "bb" * 32, "hex": "bb", "result": "sending", "height": 2, "at": 2, "worker": "BitaxeT"},
        {"hash": "cc" * 32, "hex": "cc", "result": "error: down", "height": 3, "at": 3, "worker": "S21"},
        {"hash": "dd" * 32, "hex": "dd", "result": "bad-cb-height", "height": 4, "at": 4, "worker": "nope"},
        {"hash": "ee" * 32, "hex": "ee", "result": "stale", "height": 5, "at": 5, "worker": "old"},
        {"hash": "bb" * 32, "hex": "bb", "result": "error: timeout", "height": 2, "at": 6, "worker": "BitaxeT"},
    ]
    with open(os.path.join(pool_p.data_dir, "blocks_found.jsonl"), "w") as f:
        for entry in saved_blocks:
            f.write(json.dumps(entry) + "\n")
    sent.clear()
    pool_p.rpc.call = ok_submit
    await pool_p.replay_found_blocks()
    again = []
    pool_p.rpc.call = lambda method, *params, timeout=15: again.append(params[0])
    await pool_p.replay_found_blocks()
    check("a restart sends only saved blocks the node never accepted, once",
          sent == ["cc", "bb"] and again == [] and {b["hash"]: b["result"] for b in pool_p.state["blocks"]} == {"cc" * 32: None, "bb" * 32: None},
          "(sent %s, again %s)" % (sent, again))

    # "inconclusive": the node stored the block, but another block at this height is its tip (it lost the race).
    # Sending it again only gets "duplicate" (Bitcoin Core 32.1 on regtest), which must not turn it into "accepted"
    pool_i = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-inconclusive-"))
    pool_i.update_template = no_template
    asked = []

    def node(first, confirmations):
        def call(method, *params, timeout=15):
            asked.append(method)
            if method == "submitblock":
                if asked.count("submitblock") == 1:
                    if isinstance(first, Exception):
                        raise first
                    return first
                return "duplicate"
            if method == "getblock":
                return {"hash": params[0], "confirmations": confirmations}
            raise AssertionError(method)
        return call
    pool_i.rpc.call = node("inconclusive", -1)
    await pool_i.found_block(miner, job, b"\x33" * 80, b"", 1e15)
    lost = asked == ["submitblock"] and pool_i.state["blocks"][-1]["result"] == "inconclusive"
    asked.clear()
    pool_i.rpc.call = node(TimeoutError("timed out"), -1)  # the try that timed out reached the node; the block lost
    await pool_i.found_block(miner, job, b"\x44" * 80, b"", 1e15)
    late_lost = asked == ["submitblock", "submitblock", "getblock"] and pool_i.state["blocks"][-1]["result"] == "inconclusive"
    asked.clear()
    pool_i.rpc.call = node(TimeoutError("timed out"), 1)  # same, and the block is in the node's chain
    await pool_i.found_block(miner, job, b"\x55" * 80, b"", 1e15)
    late_won = pool_i.state["blocks"][-1]["result"] is None
    check("a block that lost the race stays 'inconclusive', never 'accepted'; a 'duplicate' is checked against the node's chain",
          lost and late_lost and late_won and pool_i.pending_found_blocks() == [],
          "(lost %s, late lost %s, late won %s, pending %d)" % (lost, late_lost, late_won, len(pool_i.pending_found_blocks())))

    # v0.1.82: when asking whether a "duplicate" block is in the chain fails, ask again; never guess "accepted"
    pool_g = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-getblock-"))
    pool_g.update_template = no_template
    asked.clear()

    def flaky_getblock(method, *params, timeout=15):
        asked.append(method)
        if method == "submitblock":
            if asked.count("submitblock") == 1:
                raise TimeoutError("timed out")  # reached the node anyway
            return "duplicate"
        if method == "getblock":
            if asked.count("getblock") < 3:
                raise ConnectionRefusedError("node restarting")
            return {"hash": params[0], "confirmations": -1}  # it lost the race
        raise AssertionError(method)
    pool_g.rpc.call = flaky_getblock
    await pool_g.found_block(miner, job, b"\x66" * 80, b"", 1e15)
    asked_again = asked.count("getblock") == 3 and pool_g.state["blocks"][-1]["result"] == "inconclusive"
    # the pool stops while the node still can't be asked: no verdict is written down, the block stays pending
    pool_h = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-getblock-stop-"))
    pool_h.update_template = no_template
    asked.clear()

    def no_getblock(method, *params, timeout=15):
        asked.append(method)
        if method == "submitblock":
            return "duplicate"
        raise ConnectionRefusedError("node restarting")
    pool_h.rpc.call = no_getblock
    pool_h.stopping = True  # deadline long past
    await pool_h.found_block(miner, job, b"\x67" * 80, b"", 1e15)
    unknown = pool_h.state["blocks"][-1]["result"]
    check("a 'duplicate' whose chain status can't be asked yet is asked again, never guessed as accepted; "
          "stopping leaves it pending for the next start",
          asked_again and str(unknown).startswith("error:") and len(pool_h.pending_found_blocks()) == 1,
          "(asked again %s, while stopping %r)" % (asked_again, unknown))

    # a busy node answers HTTP 503 with no JSON (work queue full): not its verdict, so the block is sent again
    pool_b = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-busy-"))
    pool_b.update_template = no_template
    asked.clear()

    def busy(method, *params, timeout=15):
        asked.append(method)
        if len(asked) < 3:
            raise P.RPCError("HTTP 503")
        return None
    pool_b.rpc.call = busy
    await pool_b.found_block(miner, job, b"\x66" * 80, b"", 1e15)
    busy_ok = asked == ["submitblock"] * 3 and pool_b.state["blocks"][-1]["result"] is None
    asked.clear()

    def decode(method, *params, timeout=15):
        asked.append(method)
        raise P.RPCError({"code": -22, "message": "Block decode failed"})
    pool_b.rpc.call = decode
    await pool_b.found_block(miner, job, b"\x77" * 80, b"", 1e15)
    verdict_b = pool_b.state["blocks"][-1]["result"]
    decode_ok = asked == ["submitblock"] and verdict_b == "node error -22: Block decode failed"
    check("a busy node (HTTP 503, no JSON) gets the block again; the node's own error is final and not resent at the next start",
          busy_ok and decode_ok and pool_b.pending_found_blocks() == [], "(busy %s, %r)" % (busy_ok, verdict_b))

    # a block found while the pool is stopping is still sent; one still retrying gets until the stop deadline
    async def stop_after(p, seconds):
        await asyncio.sleep(seconds)
        await p.stop()
    pool_t = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-stopping-"))
    pool_t.update_template = no_template
    asked.clear()
    pool_t.rpc.call = lambda method, *params, timeout=15: asked.append(method)  # None: accepted
    pool_t.stopping = True  # its deadline (0) is long past
    await pool_t.found_block(miner, job, b"\x88" * 80, b"", 1e15)
    found_stopping = asked == ["submitblock"] and pool_t.state["blocks"][-1]["result"] is None
    P.SUBMIT_RETRY_S, P.STOP_SUBMIT_S = 0.05, 2.0
    pool_u = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-stopretry-"))
    pool_u.update_template = no_template
    asked.clear()

    def back_soon(method, *params, timeout=15):
        asked.append(method)
        if len(asked) < 4:
            raise ConnectionRefusedError("node restarting")
        return None
    pool_u.rpc.call = back_soon
    stopping = asyncio.get_running_loop().create_task(stop_after(pool_u, 0.02))
    await pool_u.found_block(miner, job, b"\x99" * 80, b"", 1e15)
    await stopping
    kept_going = len(asked) == 4 and pool_u.state["blocks"][-1]["result"] is None
    P.STOP_SUBMIT_S = 0.3
    pool_v = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-stopdown-"))
    pool_v.update_template = no_template
    asked.clear()

    def down(method, *params, timeout=15):
        asked.append(method)
        raise ConnectionRefusedError("node down")
    pool_v.rpc.call = down
    t0 = time.time()
    stopping = asyncio.get_running_loop().create_task(stop_after(pool_v, 0.02))
    await pool_v.found_block(miner, job, b"\xaa" * 80, b"", 1e15)
    await stopping
    took = time.time() - t0
    P.SUBMIT_RETRY_S, P.STOP_SUBMIT_S = 0.01, 20.0
    gave_up = len(asked) >= 3 and 0.25 <= took < 2 and len(pool_v.pending_found_blocks()) == 1
    check("a block found while stopping is still sent; a retry keeps going until the stop deadline, then waits for the next start",
          found_stopping and kept_going and gave_up,
          "(found while stopping %s, node back in time %s, gave up after %.2f s and %d tries)" % (found_stopping, kept_going, took, len(asked)))
    await asyncio.sleep(0.05)


asyncio.run(release_0137_tests())

# chip errors in a Bitaxe's first 5 minutes (its start-up burst) don't count toward its error rate
_e = [dict(asic_errors=c, uptime=u) for c, u in ((0, 30), (900, 120), (1064, 240), (1064, 320), (1070, 500))]
for _i, _x in enumerate(_e):
    server.track_error_rate("warm", _x, 5000.0 + (_x["uptime"]))
check("chip errors: the start-up burst is left out of the error rate",
      [x.get("errors_per_min") for x in _e] == [None, None, None, None, 2.0], str([x.get("errors_per_min") for x in _e]))

# tuning history: a Bitaxe's change is logged with its settled readings before and 40 minutes after
server.tuning_history.clear()
_tm = {"kind": "bitaxe", "name": "BitaxeH", "frequency": 575, "core_mv": 1275, "uptime": 3600, "errors_per_min": 1.5,
       "temp": 58.0, "temp2": 57.0, "fan": 64.0, "power": 24.2, "ths": 1.17, "ths_long": 1.16}
import collections  # noqa: E402
server.error_counts["h"] = collections.deque([(8100.0, 10), (9000.0, 12)])  # 10+ minutes of error data
server.track_tuning("h", dict(_tm), 9000.0)
server.track_tuning("h", dict(_tm), 9005.0)  # settled readings: the "before"
_tm2 = dict(_tm, frequency=600, uptime=30, errors_per_min=None)
server.track_tuning("h", _tm2, 9010.0)  # the change (and the restart)
_ev = server.tuning_history[-1] if server.tuning_history else {}
server.error_counts["h"] = collections.deque([(9010.0 + 400, 10), (9010.0 + 1200, 12)])
server.track_tuning("h", dict(_tm2, uptime=1200, errors_per_min=0.5, temp=59.6), 9010.0 + 1200)  # too soon for "after"
server.error_counts["h"] = collections.deque([(9010.0 + 2300, 0), (9010.0 + 2400, 0)])  # only 100 s of error data
server.track_tuning("h", dict(_tm2, uptime=2500, errors_per_min=0.0, temp=59.6), 9010.0 + server.TUNE_AFTER_S - 1)
server.track_tuning("h", dict(_tm2, uptime=2500, errors_per_min=0.0, temp=59.6), 9010.0 + server.TUNE_AFTER_S + 1)
_short = _ev.get("after") is None  # an error rate from under 10 minutes of data doesn't count yet
server.error_counts["h"] = collections.deque([(9010.0 + 1700, 0), (9010.0 + 2400, 0)])
_early = _ev.get("after") is None
server.track_tuning("h", dict(_tm2, uptime=2500, errors_per_min=0.5, temp=59.6, power=25.4), 9010.0 + server.TUNE_AFTER_S)
_saved = server.load_json(server.TUNING_PATH, [])
check("tuning history: a change is logged with its readings before and 40 minutes after",
      len(server.tuning_history) == 1 and _ev["from"] == {"freq": 575, "mv": 1275} and _ev["to"] == {"freq": 600, "mv": 1275}
      and _ev["before"]["temp"] == 58.0 and _ev["before"]["err"] == 1.5 and _early and _short and _ev["after"]["temp"] == 59.6
      and _ev["after"]["w"] == 25.4 and len(_saved) == 1 and _saved[0]["after"]["err"] == 0.5, str(_ev))

# "after" waits for the pool's own count on a miner connected to Solo45 (up to 2 hours), and a miner changed
# again before its "after" was taken gets its last settled readings instead
server.tuning_history.clear()
_w = {"name": "BitaxeS", "connected": 0.0, "hashrate_1h": 1.2e12}
_old_workers = server.S["solo45"].get("workers")
server.S["solo45"]["workers"] = [_w]
_sm = {"kind": "bitaxe", "name": "BitaxeS", "frequency": 600, "core_mv": 1275, "uptime": 5000, "errors_per_min": 0.0,
       "temp": 58.0, "temp2": 57.0, "fan": 64.0, "power": 25.0, "ths": 1.2, "ths_long": 1.2}
server.error_counts["s"] = collections.deque([(50000.0, 0), (51000.0, 0)])
server.track_tuning("s", dict(_sm), 51000.0)
server.track_tuning("s", dict(_sm, frequency=625, uptime=30, errors_per_min=None), 51005.0)  # change; pool reconnects
_w["connected"] = 51005.0 + 1000  # connected only 1500 s ago at the 40-minute mark: the pool's count isn't ready
server.error_counts["s"] = collections.deque([(51005.0 + 1700, 0), (51005.0 + 2500, 0)])
server.track_tuning("s", dict(_sm, frequency=625, uptime=2500), 51005.0 + 2500)
_waits = server.tuning_history[-1]["after"] is None
_w["connected"] = 51005.0  # now 2600 s connected: seen is known
server.error_counts["s"] = collections.deque([(51005.0 + 1800, 0), (51005.0 + 2600, 0)])
server.track_tuning("s", dict(_sm, frequency=625, uptime=2600), 51005.0 + 2600)
_filled = (server.tuning_history[-1]["after"] or {}).get("seen") == 1.0
server.tuning_history[-1]["after"] = None  # 2-hour cap: a miner that keeps reconnecting still gets its "after"
_w["connected"] = 51005.0 + 7000
server.error_counts["s"] = collections.deque([(51005.0 + 6400, 0), (51005.0 + 7200, 0)])
server.track_tuning("s", dict(_sm, frequency=625, uptime=7200), 51005.0 + 7200)
_capped = server.tuning_history[-1]["after"] is not None and server.tuning_history[-1]["after"]["seen"] is None
# changed again before "after": the settled readings taken 45 minutes after the first change fill it
server.tuning_history.clear(); server.tune_steady.pop("s", None); server.tune_seen.pop("s", None)
_w["connected"] = 60000.0
server.error_counts["s"] = collections.deque([(59000.0, 0), (60000.0, 0)])
server.track_tuning("s", dict(_sm), 60000.0)
server.track_tuning("s", dict(_sm, frequency=625, uptime=30, errors_per_min=None), 60005.0)
_w["connected"] = 61000.0  # reconnected later: seen not ready when the settled readings are taken
server.error_counts["s"] = collections.deque([(60005.0 + 1900, 0), (60005.0 + 2700, 0)])
server.track_tuning("s", dict(_sm, frequency=625, uptime=2700, temp=60.1), 60005.0 + 2700)
_still = server.tuning_history[-1]["after"] is None
server.track_tuning("s", dict(_sm, frequency=650, uptime=30, errors_per_min=None), 60005.0 + 2705)
_carried = (server.tuning_history[-2]["after"] or {}).get("temp") == 60.1 and len(server.tuning_history) == 2
server.S["solo45"]["workers"] = _old_workers
check("tuning history: 'after' waits for the pool's count, and a quick second change keeps the first one's readings",
      _waits and _filled and _capped and _still and _carried, str((_waits, _filled, _capped, _still, _carried)))

# chip error counter glitches: an empty or partial list is no reading; dips, gaps and a returning total don't read
# as errors; real heavy errors, even uneven ones, still do; a real counter reset is picked up again
_none = [server.asic_error_count(x) for x in ({"hashrateMonitor": {"asics": []}}, {}, {"hashrateMonitor": "x"},
         {"hashrateMonitor": {"asics": 5}}, {"hashrateMonitor": {"asics": [{"total": 1.2}]}},
         {"hashrateMonitor": {"asics": [{"errorCount": 5}, {"total": 1}]}}, {"hashrateMonitor": {"asics": ["x"]}})]
_two = server.asic_error_count({"hashrateMonitor": {"asics": [{"errorCount": 5}, {"errorCount": 7}]}})


def _run(key, seq, t0, step=5.0, up0=3000):
    """Feed (count or None or ('gap', seconds)) readings 5 s apart with uptime rising; return the rates."""
    server.restart_errors(key)
    server.error_uptime.pop(key, None)
    out, t, up = [], t0, up0
    for c in seq:
        if isinstance(c, tuple):  # no readings at all for a while (the miner didn't answer)
            t += c[1]; up += c[1]
            continue
        r = {"asic_errors": c, "uptime": up}
        server.track_error_rate(key, r, t)
        out.append(r.get("errors_per_min"))
        t += step; up += step
    return out


def _peak(rates):
    vals = [x for x in rates if x is not None]
    return max(vals) if vals else None


_cases = {
    "reconnect 0": _run("g1", [2253, 2253, 0, 2253] + [2253] * 30 + [2254], 20000.0),
    "dashboard starts on a 0": _run("g2", [0, 2253] + [2253] * 30, 30000.0),
    "0, then a 70 s gap": _run("g4", [2253] * 30 + [0, ("gap", 70)] + [2253] * 60, 50000.0),
    "0, then back in steps": _run("g5", [2253] * 30 + [0, 1126, 2253] + [2253] * 60, 60000.0),
    "small dip": _run("g6", [2253] * 30 + [2103, 2253] + [2253] * 60, 70000.0),
    "zeros for 4 polls": _run("g7", [2253] * 30 + [0] * 4 + [2253] * 60, 80000.0),
    "empty readings": _run("g8", [2253] * 30 + [None] * 3 + [2253] * 60, 90000.0),
}
_glitch_ok = all(_peak(v) is not None and _peak(v) <= 1.0 for v in _cases.values())
_heavy = _run("g3", [1000 + 300 * i for i in range(40)], 40000.0)  # a really bad setting: 300 errors every 5 s
_uneven = _run("g9", [1000 + sum((250, 150)[j % 2] for j in range(i)) for i in range(60)], 100000.0)
_steppy = _run("g10", [1000 + sum((250, 0)[j % 2] for j in range(i)) for i in range(60)], 110000.0)
_reset = _run("g11", [2253] * 30 + [i for i in range(0, 50)], 120000.0)  # counter really reset to 0, no reboot
_stale = _run("g12", [2253] * 30 + [None] * 30, 130000.0)  # counters gone for 2.5 minutes
_r = {"asic_errors": 50, "uptime": 40}  # a real restart (uptime went down) starts over, in warm-up
server.track_error_rate("g3", _r, 40300.0)
check("chip errors: counter glitches don't read as errors, real heavy errors still do",
      _none == [None] * 7 and _two == 12 and _glitch_ok and _heavy[-1] and _heavy[-1] > 3000
      and _uneven[-1] and 2200 < _uneven[-1] < 2600 and _steppy[-1] and 1300 < _steppy[-1] < 1700
      and _reset[-1] is not None and 10 <= _reset[-1] <= 14 and _stale[-1] is None
      and server.error_span("g12", 130000.0 + 5 * 60) == 0 and _r["errors_per_min"] is None
      and not server.error_counts["g3"],
      str((_none, _two, {k: _peak(v) for k, v in _cases.items()}, _heavy[-1], _uneven[-1], _steppy[-1], _reset[-1],
           _stale[-1])))

# chip domains: one stuck at 0 for 10 minutes while the others hash counts as stopped (not during warm-up)
_d = lambda doms: {"hashrateMonitor": {"asics": [{"total": 1, "errorCount": 1, "domains": doms}]}}
_doms_ok = (server.asic_domains(_d([408.0, 0, 367.2, 0])) == [408.0, 0.0, 367.2, 0.0] and server.asic_domains({}) is None
            and server.asic_domains(_d("x")) is None and server.asic_domains(_d([1, None])) is None)
server.domain_zero_since.pop("dd", None)
_seq = []
for _i in range(150):  # 12.5 minutes, 5 s apart, domains 2 and 4 stopped
    _r = {"domains": [408.0, 0.0, 367.0, 0.0], "uptime": 3600 + 5 * _i}
    server.track_domains("dd", _r, 70000.0 + 5 * _i)
    _seq.append(_r["dead_domains"])
_r2 = {"domains": [400.0, 380.0, 370.0, 360.0], "uptime": 4400}  # restarted fine
server.track_domains("dd", _r2, 70800.0)
_r3 = {"domains": [0.0, 0.0, 300.0, 0.0], "uptime": 60}  # still starting: not counted
for _i in range(150):
    server.track_domains("dd", _r3, 71000.0 + 5 * _i)
_st = server.miner_status({"ok": True, "kind": "bitaxe", "dead_domains": 2, "domains": [1, 0, 1, 0]}, None)
check("chip domains: a domain stuck at 0 for 10 minutes is flagged, not during warm-up",
      _doms_ok and _seq[100] == 0 and _seq[-1] == 2 and _r2["dead_domains"] == 0 and _r3["dead_domains"] == 0
      and _st == ("warn", "2 of 4 chip domains stopped"), str((_doms_ok, _seq[100], _seq[-1], _r2.get("dead_domains"), _st)))

# all-time best: a Braiins restart resets the miner's own record, the kept one stays
with server.lock:
    _old = (server.S["ever"], server.S["daily"], server.S["miners"])
    server.S["daily"] = {"date": "2026-01-01", "since": 0, "miners": {"T21": {"best": 2e9, "at": 1, "hashes": 0.0}}}
    server.S["miners"] = {"1": {"name": "T21", "best": 5e8}, "2": {"name": "Bx", "best": 1.7e9}}
    server.S["ever"] = {"Bx": 1e9, "Old": 3.0}
    _rose = server.track_ever()
    _ever = dict(server.S["ever"])
    server.S["miners"]["1"]["best"] = 1e3
    _rose2 = server.track_ever()
    server.S["ever"], server.S["daily"], server.S["miners"] = _old
_ihtml = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), encoding="utf-8").read()
check("all-time best: kept above a restarted miner's own record, and shown on the card",
      _rose and not _rose2 and _ever == {"T21": 2e9, "Bx": 1.7e9, "Old": 3.0} and "miner_best_ever" in _ihtml,
      str((_rose, _rose2, _ever)))

# best-share round: Refresh starts it over for every miner, and it is saved for the next start
_code, _r = server.reset_round()
_saved = json.load(open(server.ROUND_PATH))
with server.lock:
    _since = server.S["round"]["since"]
    server.note_round_shares([{"worker": w, "share": d, "t": _since + dt, "rejected": rej} for w, d, dt, rej in (
        ("A", 500.0, 1, False), ("B", 9000.0, 2, False), ("A", 7000.0, 3, False),
        ("A", 99999.0, 4, True), ("B", 90000.0, -10, False))])  # a rejected share and one from before Refresh don't count
    _br = server.best_round()
check("best-share round: highest first, reset saved",
      _code == 200 and [(m["name"], m["best"]) for m in _br["miners"]] == [("B", 9000.0), ("A", 7000.0)]
      and _saved["since"] == _since and _saved["miners"] == {}, str(_br))
server.reset_round()
check("best-share round: Refresh clears every miner", server.best_round()["miners"] == [])

# journey to beat the best share: Solo45's work since that share, from the 30 s history (a gap keeps the rate)
with server.lock:
    _old_h = server.S["history"]
    server.S["history"] = [[1000, 5.0, {"Solo45": 2.0}], [1030, 5.0, {"Solo45": 4.0, "AtlasPool": 1.0}],
                           [1090, 1.0, {"AtlasPool": 1.0}], [1120, 1.0]]  # the last is an old-format reading
    _w1 = server.solo45_hashes_since(1015, 9.0, 1150)  # 2 x 15 + 4 x 60 + 0 x 60 = 270 TH
    _w2 = server.solo45_hashes_since(500, 9.0, 1150)   # before the history: its oldest rate, 2 x 500 + 270 + 2 x 15
    _j = server.journey(2.7e14 / 2 ** 32, 1015, "T21", 4.0, 1150)
    _jnone = (server.journey(0, 1015, "T21", 4.0, 1150), server.journey(5e9, None, "T21", 4.0, 1150))
    server.S["history"] = []
    _w3 = server.solo45_hashes_since(100, 2.0, 160)   # no history yet: the current rate
    server.S["history"] = _old_h
try:
    _jsnap = server.snapshot()["journey"]
except Exception as e:
    _jsnap = repr(e)
check("journey to beat the best share: work since it from the history, chance, today and round in the snapshot",
      abs(_w1 - 270e12) < 1 and abs(_w2 - 1300e12) < 1 and abs(_w3 - 120e12) < 1
      and abs(_j["progress"] - 1) < 1e-9 and abs(_j["chance"] - (1 - server.math.exp(-1))) < 1e-9 and abs(_j["expected_s"] - 67.5) < 1e-6
      and _jnone == (None, None) and isinstance(_jsnap, dict) and set(_jsnap) == {"today", "round", "month"}
      and "renderJourney(\"roundJourney\"" in _ihtml and "state.journey.round = null" in _ihtml,
      str((_w1, _w2, _w3, _j, _jnone, _jsnap)))

# journey to beat this month's best share: a past day's share counts from its time (or, unsaved, the end of that day)
with server.lock:
    _old = (server.S["best_history"], server.S["daily"], server.S["history"])
    _d0 = server.datetime(2026, 11, 14, tzinfo=server.local_now().tzinfo).timestamp()
    server.S["daily"] = {"date": "2026-11-16", "since": _d0 + 2 * 86400, "miners": {}}
    server.S["history"] = []  # today's work: 2 TH/s for an hour = 7.2e15
    _hist = [{"date": "2026-10-30", "best": 9e12, "typical": 1.0},  # last month: not this month's best
             {"date": "2026-11-14", "best": 4e9, "name": "T21", "typical": 1000.0},
             {"date": "2026-11-15", "best": 1e9, "name": "Bx", "typical": 500.0}]
    server.S["best_history"] = _hist
    _now, _need = _d0 + 2 * 86400 + 3600, 4e9 * 2 ** 32
    _bt = {"fleet": {"best": 2e9, "at": _d0 + 2 * 86400 + 60, "name": "S19"}}
    _m1 = server.month_journey(_bt, 2.0, _now)  # the 11-14 time was not saved: counted from the end of that day
    _hist[1]["at"] = _d0 + 6 * 3600  # saved: 3/4 of that day still counts
    _m2 = server.month_journey(_bt, 2.0, _now)
    _m3 = server.month_journey({"fleet": dict(_bt["fleet"], best=5e9)}, 2.0, _now)  # today's is the month's best
    server.S["best_history"], server.S["daily"], server.S["history"] = _old
check("journey to beat this month's best share: from a past day's time or the end of it, or today's",
      _m1["best"] == 4e9 and _m1["at_known"] is False and _m1["at"] == _d0 + 86400 and _m1["date"] == "2026-11-14"
      and abs(_m1["progress"] - (500 * 2 ** 32 + 7.2e15) / _need) < 1e-12
      and _m2["at_known"] is True and abs(_m2["progress"] - (1250 * 2 ** 32 + 7.2e15) / _need) < 1e-12
      and _m3["best"] == 5e9 and "date" not in _m3
      and '"at": bt["fleet"]["at"]' in _src and "renderJourney(\"monthJourney\"" in _ihtml,
      str((_m1, _m2, _m3)))

# a miner on a Bitcoin Cash pool reports BCH's difficulty: while Solo45 answers, the node's number stays
with server.lock:
    _old = (server.S["solo45"], server.S["netdiff"])
    server.S["solo45"], server.S["netdiff"] = {"up": True}, 148e12
server.record("10.9.9.77", {"name": "BchMiner", "kind": "braiins", "ths": 100.0, "netdiff": 502e9, "reward_sats": 313000000}, None)
_kept = server.S["netdiff"]
with server.lock:
    server.S["solo45"] = {"up": False}
server.record("10.9.9.77", {"name": "BchMiner", "kind": "braiins", "ths": 100.0, "netdiff": 147e12}, None)
_fallback = server.S["netdiff"]
with server.lock:
    server.S["solo45"], server.S["netdiff"] = _old
    server.S["miners"].pop("10.9.9.77", None)
check("network difficulty: a miner on another chain can't change it while Solo45 answers", _kept == 148e12 and _fallback == 147e12,
      str((_kept, _fallback)))

# Braiins OS metrics page: the PSU's measured watts and voltage (0 W = this PSU doesn't report watts)
_m = server.parse_braiins_metrics(
    '# HELP miner_power Metrics\nminer_power{socket="N/A",type="estimated"} 1953.4 1792096564103\n'
    'miner_power{socket="N/A",type="psu"} 2115 1792096564103\n'
    'shared_psu_voltage{type="feedback"} 12.8545 1792096564103\nshared_psu_voltage{type="setpoint"} 12.79 1792096564103\n')
_m0 = server.parse_braiins_metrics('miner_power{socket="N/A",type="psu"} 0 1\n')
_real_text = server.http_text
server.http_text = lambda url, timeout=3: (_ for _ in ()).throw(OSError("no metrics page"))
_fail = server.braiins_metrics("10.9.9.30", now=1000.0)
server.http_text = lambda url, timeout=3: 'miner_power{socket="N/A",type="psu"} 2000 1\n'
_cached = server.braiins_metrics("10.9.9.30", now=1100.0)  # a failure is retried only after 10 minutes
_retried = server.braiins_metrics("10.9.9.30", now=1000.0 + server.BRAIINS_METRICS_RETRY_S + 1)
server.http_text = _real_text
check("Braiins metrics page: the PSU's measured watts and voltage, a missing page retried later",
      _m == {"psu_w": 2115.0, "psu_v": 12.8545} and _m0["psu_w"] == 0.0 and not _fail["ok"] and not _cached["ok"]
      and _retried["ok"] and _retried["psu_w"] == 2000.0, str((_m, _m0, _fail, _retried)))

# the tuning report's voltage floor: learned from an error jump after a voltage drop, or marked by hand
server.volt_floors.clear()
_r = {"kind": "bitaxe", "name": "BitaxeV", "frequency": 575}
server.track_volt_floor("v", dict(_r, core_mv=1265, errors_per_min=2.0), 1000.0)
server.track_volt_floor("v", dict(_r, core_mv=1240, errors_per_min=None), 1010.0)  # lowered (and restarted)
server.track_volt_floor("v", dict(_r, core_mv=1240, errors_per_min=25.0), 1500.0)  # too soon to judge
_early = "BitaxeV" not in server.volt_floors
_out = dict(_r, core_mv=1240, errors_per_min=24.0)
server.track_volt_floor("v", _out, 1010.0 + server.VOLT_WATCH_S)
_f = server.floor_for("BitaxeV", 575) or {}
server.track_volt_floor("q", dict(_r, name="BitaxeQ", core_mv=1250, errors_per_min=2.0), 1000.0)
server.track_volt_floor("q", dict(_r, name="BitaxeQ", core_mv=1225, errors_per_min=None), 1010.0)
server.track_volt_floor("q", dict(_r, name="BitaxeQ", core_mv=1225, errors_per_min=3.0), 1010.0 + server.VOLT_WATCH_S)
_quiet = "BitaxeQ" not in server.volt_floors
server.S["miners"]["10.9.9.20"] = {"ip": "10.9.9.20", "name": "BitaxeM", "kind": "bitaxe", "core_mv": 1275, "frequency": 575}
_mk = server.set_volt_floor({"name": "BitaxeM", "action": "mark"})
_marked = (server.floor_for("BitaxeM", 575) or {}).get("mv") == 1275 and server.S["miners"]["10.9.9.20"]["volt_floor"]["why"] == "marked"
_saved = server.load_json(server.VOLT_PATH, {}).get("BitaxeM", {}).get("575", {}).get("mv") == 1275
_cl = server.set_volt_floor({"name": "BitaxeM", "action": "clear"})
_bad = server.set_volt_floor({"name": "BitaxeM", "action": "clear"})[0] == 400
_back = server.restore_volt_floors({"BitaxeR": {"mv": 1260, "freq": 600, "why": "marked"}, "Junk": {"mv": "x"}})
server.S["miners"].pop("10.9.9.20", None)
check("tuning report: a voltage floor is learned from an error jump, marked, forgotten and restored",
      _early and _f.get("mv") == 1265 and _f.get("tried_mv") == 1240 and _out.get("volt_floor") == _f and _quiet
      and _mk[0] == 200 and _marked and _saved and _cl[0] == 200 and "BitaxeM" not in server.volt_floors and _bad
      and _back == 1 and (server.floor_for("BitaxeR", 600) or {}).get("mv") == 1260,
      "(%s)" % {k: v for k, v in (("floor", _f), ("quiet", _quiet), ("marked", _marked), ("restored", _back))})

# one floor per frequency: a floor learned at a lower frequency doesn't replace one marked at a higher frequency
server.volt_floors.clear()
server.S["miners"]["10.9.9.21"] = {"ip": "10.9.9.21", "name": "BitaxeF", "kind": "bitaxe", "core_mv": 1300, "frequency": 575}
server.set_volt_floor({"name": "BitaxeF", "action": "mark"})  # 1300 mV at 575 MHz
_r = {"kind": "bitaxe", "name": "BitaxeF", "frequency": 550}
server.track_volt_floor("f", dict(_r, core_mv=1250, errors_per_min=1.0), 5000.0)
server.track_volt_floor("f", dict(_r, core_mv=1225, errors_per_min=None), 5010.0)
server.track_volt_floor("f", dict(_r, core_mv=1225, errors_per_min=20.0), 5010.0 + server.VOLT_WATCH_S)  # learns 1250 at 550
_both = (server.floor_for("BitaxeF", 575) or {}).get("mv") == 1300 and (server.floor_for("BitaxeF", 560) or {}).get("mv") == 1250 \
    and server.floor_for("BitaxeF", 500) is None
server.S["miners"]["10.9.9.21"]["frequency"] = 600
_hi = server.set_volt_floor({"name": "BitaxeF", "action": "clear"})  # forgets the one in effect at 600 MHz: 1300 at 575
_left = sorted(server.volt_floors.get("BitaxeF", {})) == ["550"] and (server.floor_for("BitaxeF", 600) or {}).get("mv") == 1250
_old = server.as_floor_map({"BitaxeO": {"mv": 1275, "freq": 575, "why": "marked", "at": 1}})
_old_ok = _old == {"BitaxeO": {"575": {"mv": 1275, "freq": 575, "why": "marked", "at": 1}}}
_rb = server.restore_volt_floors({"BitaxeO": {"mv": 1275, "freq": 575, "why": "marked", "at": 1}})
server.S["miners"].pop("10.9.9.21", None)
check("tuning report: one voltage floor per frequency (the highest in effect counts; v0.1.37 files still load)",
      _both and _hi[0] == 200 and _left and _old_ok and _rb == 1 and (server.floor_for("BitaxeO", 600) or {}).get("mv") == 1275,
      "(both %s, clear %s, left %s, old %s)" % (_both, _hi, _left, _old_ok))
# dashboard changes only from its own page: another site's request is turned away, whatever the browser's age
def _origin_ok(**headers):
    h = types.SimpleNamespace(headers={k.replace("_", "-"): v for k, v in headers.items()})
    return server.Handler.same_origin(h)


_own = _origin_ok(Sec_Fetch_Site="same-origin", Origin="http://umbrel.local:2345", Host="umbrel.local:2345")
_typed = _origin_ok(Sec_Fetch_Site="none")
_cross = _origin_ok(Sec_Fetch_Site="cross-site", Origin="https://evil.example", Host="umbrel.local:2345")
_app = _origin_ok(Sec_Fetch_Site="same-site", Origin="http://umbrel.local:9999", Host="umbrel.local:2345")
_old_own = _origin_ok(Origin="http://umbrel.local:2345", Host="umbrel.local:2345")
_old_fwd = _origin_ok(Origin="http://umbrel.local:2345", Host="solo45-pool_dashboard_1:8099", X_Forwarded_Host="umbrel.local:2345")
_old_cross = _origin_ok(Origin="https://evil.example", Host="umbrel.local:2345")
_null = _origin_ok(Origin="null", Host="umbrel.local:2345")
_script = _origin_ok(Host="10.21.22.146:8099")
check("dashboard: changes from another website or app are refused, the dashboard's own page and scripts get through",
      _own and _typed and not _cross and not _app and _old_own and _old_fwd and not _old_cross and not _null and _script,
      "(own %s, cross %s, app %s, old own %s, old fwd %s, old cross %s, null %s, script %s)"
      % (_own, _cross, _app, _old_own, _old_fwd, _old_cross, _null, _script))
# v0.1.58: overheat safe mode on a Bitaxe, and Avalon fan settings in the backup
server.tuning_history.append({"name": "BitaxeTrip", "at": 1, "from": {"freq": 800, "mv": 1205}, "to": {"freq": 700, "mv": 1105},
                              "before": None, "after": None})
_trip = dict(kind="bitaxe", ok=True, name="BitaxeTrip", frequency=700, core_mv=1105, fan_auto=0, fan_manual=100, overheat=False)
_st_trip = server.miner_status(_trip, None)
_st_hot = server.miner_status(dict(_trip, overheat=True), None)
_st_auto = server.miner_status(dict(_trip, fan_auto=1), None)
_st_moved = server.miner_status(dict(_trip, frequency=650), None)
server.tuning_history.pop()
_av_before = (dict(server.CFG.get("avalon_fan") or {}), dict(server.CFG.get("avalon_target") or {}))
_n_av = server.restore_avalon({"10.9.9.21": 40, "10.9.9.22": 50, "x": 50, "10.9.9.23": 5}, {"10.9.9.22": 72, "10.9.9.24": 99})
_av_after = (dict(server.CFG.get("avalon_fan") or {}), dict(server.CFG.get("avalon_target") or {}))
_src = open(os.path.join(os.path.dirname(os.path.abspath(server.__file__)), "server.py"), encoding="utf-8").read()
server.restore_avalon(*_av_before) or (server.save_config({"avalon_fan": _av_before[0], "avalon_target": _av_before[1]}),
                                       server.CFG.update(avalon_fan=_av_before[0], avalon_target=_av_before[1]))
check("Bitaxe overheat safe mode is flagged with the settings to put back; Avalon fan settings restore from a backup",
      _st_trip[0] == "warn" and "800 MHz / 1205 mV" in _st_trip[1] and "Overheat safe mode" in _st_hot[1]
      and _st_auto[1] != _st_trip[1] and "Fan stuck" in _st_moved[1] and "MHz" not in _st_moved[1]
      and _n_av == 2 and _av_after == ({"10.9.9.21": 40}, {"10.9.9.22": 72})
      and '"avalon_fan": dict(CFG.get("avalon_fan")' in _src,
      "(trip %s, hot %s, auto %s, moved %s, restored %s %s)" % (_st_trip, _st_hot[1], _st_auto[1], _st_moved[1], _n_av, _av_after))
# v0.1.59: reject rate over the last hour, from the miner's own counters
def _rr(seq):
    server.rej_hist.pop("10.9.9.41", None)
    out = None
    for tt, a, r in seq:
        res = {"accepted": a, "rejected": r}
        server.track_rejects("10.9.9.41", res, tt)
        out = res
    return out
_r_hi = _rr([(0, 0, 0), (600, 500, 10), (1200, 1000, 30)])               # 30 of 1030 = 2.9%
_r_lo = _rr([(0, 0, 0), (1200, 1000, 5)])                                 # 0.5%
_r_few = _rr([(0, 0, 0), (1200, 30, 3)])                                  # too few shares to judge
_r_new = _rr([(0, 5000, 400), (1200, 6000, 401), (1300, 20, 0)])         # restarted: counts began again
_r_old = _rr([(0, 0, 0), (2000, 100, 50), (6000, 2000, 52)])             # the old burst has left the hour
_st_rej = server.miner_status(dict(kind="braiins", ok=True, name="X", rej_rate=_r_hi["rej_rate"], rej_window_s=_r_hi.get("rej_window_s")), None)
_st_low = server.miner_status(dict(kind="braiins", ok=True, name="X", rej_rate=_r_lo["rej_rate"]), None)
server.rej_hist.pop("10.9.9.41", None)
check("reject rate over the last hour: warns above 2%, ignores few shares, restarts and old bursts",
      abs(_r_hi["rej_rate"] - 30 / 1030) < 1e-9 and _st_rej[0] == "warn" and "2.9% of shares rejected (last 20 min)" in _st_rej[1]
      and abs(_r_lo["rej_rate"] - 5 / 1005) < 1e-9 and _st_low[0] == "ok" and _r_few["rej_rate"] is None
      and _r_new["rej_rate"] is None and abs(_r_old["rej_rate"] - 2 / 1902) < 1e-9,
      "(hi %s %s, lo %s %s, few %s, restart %s, old %s)" % (_r_hi["rej_rate"], _st_rej, _r_lo["rej_rate"], _st_low, _r_few["rej_rate"], _r_new["rej_rate"], _r_old["rej_rate"]))
# v0.1.65: junk usernames (ckpool bce5fc5 class): no node lookup for non-addresses, capped cache, authorize limit
class _SpkStub:
    def __init__(self):
        self.spk_cache, self.calls = {}, 0

    async def call(self, method, *a):
        self.calls += 1
        return {"isvalid": a[0].startswith("bc1q"), "scriptPubKey": "0014" + "00" * 20}


_sp = _SpkStub()
_lp = asyncio.new_event_loop()
_j1 = _lp.run_until_complete(P.Pool.script_for(_sp, "Bitaxe1"))            # plain worker name: no lookup
_j2 = _lp.run_until_complete(P.Pool.script_for(_sp, "bc1q" + "a" * 38))    # a real-looking address: looked up
_j3 = _lp.run_until_complete(P.Pool.script_for(_sp, "bc1q" + "a" * 38))    # ...and remembered
for _i in range(P.SPK_CACHE_MAX + 50):
    _lp.run_until_complete(P.Pool.script_for(_sp, "x%029d" % _i))          # plausible junk names
_jw = P.Worker.__new__(P.Worker)
_jw.pool, _jw.auth_tries = None, P.MAX_AUTHORIZE
try:
    _lp.run_until_complete(_jw.authorize(["bc1qfoo", "x"]))
    _jlim = False
except P.StratumError:
    _jlim = True
_lp.close()
check("junk usernames: no lookup for worker names, address cache capped, authorize limited per connection",
      _j1 is None and _j2 is not None and _j3 == _j2 and len(_sp.spk_cache) <= P.SPK_CACHE_MAX
      and _sp.calls == 1 + P.SPK_CACHE_MAX + 50 and _jlim and not P.address_plausible("x" * 24)
      and not P.address_plausible("bc1q-" + "a" * 30) and P.address_plausible("bc1p" + "a" * 58),
      "(calls %d, cache %d, limit %s)" % (_sp.calls, len(_sp.spk_cache), _jlim))
# v0.1.78: a POST body that isn't a JSON object is a 400, one over the size limit a 413 (not cut and parsed)
def _post(path, body, length=None):
    got = []
    h = types.SimpleNamespace(path=path, rfile=io.BytesIO(body), close_connection=False, client_address=("10.0.0.9", 1),
                              headers={"Content-Length": str(len(body) if length is None else length)},
                              send=lambda code, b, ctype: got.append(code), from_proxy=lambda: False, same_origin=lambda: True)
    server.Handler.do_POST(h)
    return got[0] if got else None, h.close_connection


_pb = [_post("/api/dash/miner", b"[1, 2]"), _post("/api/dash/miner", b'"x"'), _post("/api/dash/miner", b"\xff\xfe"),
       _post("/api/dash/miner", b"x" * 20001), _post("/api/dash/miner", b"{}", length=-5),
       _post("/api/restore", b"{" + b" " * 30000 + b"}"), _post("/api/dash/miner", b'{"a": 1}')]
check("dashboard POST: non-object JSON 400, too large 413 (connection closed), restore allows more, a good body goes on",
      [c for c, _ in _pb] == [400, 400, 400, 413, 413, 403, 403] and _pb[3][1] and not _pb[0][1], str(_pb))
# v0.1.77: Solo45 Core's template source (pool.ipc), why it used getblocktemplate, skips; v0.1.81: its own card (the
# Stratum V2 card it lived in is gone)
_ih = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), encoding="utf-8").read()
check("block templates card: template source line (IPC / getblocktemplate, fallback reason, skipped templates)",
      'id="tplIpc"' in _ih and "function ipcLine(ipc)" in _ih and "ipc.last_skip" in _ih and "fb.reason" in _ih
      and _ih.count("esc(ipc.error)") == 1)
check("no Stratum V2 card or links left on the dashboard",
      "sv2Card" not in _ih and "sv2Key" not in _ih and "stratum2+tcp" not in _ih and "authority" not in _ih.lower())


# v0.1.80: a failed update after a long-poll answer must not end the long-poll for good (nothing restarts that task)
async def longpoll_tests():
    pool = P.Pool(pool_cfg(), data_dir=tempfile.mkdtemp(prefix="solo45-longpoll-"))
    answers = [{"previousblockhash": "aa" * 32, "longpollid": "1"}, {"previousblockhash": "bb" * 32, "longpollid": "2"}]
    asked, got = [], []

    def gbt(method, *params, timeout=15):
        asked.append(params[0].get("longpollid"))
        if answers:
            return answers.pop(0)
        raise ConnectionRefusedError("node not answering")  # the long-poll then waits 5 s; the test ends first

    async def update_template(clean=False, tpl=None, source=None, **kw):
        got.append(tpl["previousblockhash"])
        if len(got) == 1:
            raise RuntimeError("node hiccup while building the job")
    pool.rpc.call = gbt
    pool.update_template = update_template
    P.LONGPOLL_RETRY_S = 0.01
    task = asyncio.get_running_loop().create_task(pool.longpoll_blocks())
    for _ in range(300):
        if (len(got) >= 2 and len(asked) >= 3) or task.done():
            break
        await asyncio.sleep(0.01)
    alive = not task.done()
    task.cancel()
    try:
        await task
    except BaseException:
        pass
    P.LONGPOLL_RETRY_S = 5.0
    check("a failed update after a long-poll answer doesn't end the long-poll: it asks again and goes on",
          alive and got == ["aa" * 32, "bb" * 32] and asked[:3] == [None, None, "2"],
          "(alive %s, updates %d, asked %s)" % (alive, len(got), asked[:3]))


asyncio.run(longpoll_tests())
print("timing: policy check of %d txs %.0f ms, two jobs %.0f ms" % (len(txs), t_eval, t_job))
print("%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
