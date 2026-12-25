#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""mtk-imsd: native Linux VoLTE & SMS-over-IMS daemon for Advan X1 (MT6789).

Talks to the MT6789 modem through ModemManager's mtk-ccci IMS bridge
(/run/mtk-ims-bridge.sock), brings up a dedicated mainline WWAN netdev
(wwan1 bound to the IMS PDN's DPMAIF net_if via `ip link add ... type wwan`),
authenticates with 3GPP IMS-AKA (USIM via AT+CSIM) + kernel IPsec (ip xfrm,
supporting hmac-sha-1-96 / hmac-md5-96 and null / aes-cbc), and handles:
  - VoLTE voice calls (SIP INVITE/183/PRACK/180/200/ACK/BYE/CANCEL + SDP
    AMR-WB / AMR-NB / PCMU / PCMA + mtk_volte_rtp PipeWire audio engine)
  - SMS over IP (SIP MESSAGE / RP-DATA / RP-ACK bridged into ModemManager)

Adapted and extended for mainline Linux WWAN & VoLTE voice from Zinwa Q25's
q25-imsd (GPL-2.0-or-later).

Usage:
  mtk-imsd run
  mtk-imsd status
  mtk-imsd dial <number>
  mtk-imsd answer
  mtk-imsd hangup
  mtk-imsd dtmf <digit>
  mtk-imsd send <number> <text>
"""
import base64
import ctypes
import hashlib
import ipaddress
import json
import os
import pwd
import queue
import random
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smspdu  # noqa: E402

SLOT = 1
BRIDGE = "/run/mtk-ims-bridge-sim1.sock"
BRIDGE_FALLBACK = "/run/mtk-ims-bridge.sock"
CTL = "/run/mtk-imsd-sim1.sock"
CTL_COMPAT = "/run/mtk-imsd.sock"
STATE_DIR = "/var/lib/mtk-imsd/sim1"
LOG_PREFIX = "mtk-imsd[sim1]"
RT_TABLE = 1403
IMS_IFNAME = "ims0"
WWAN_PARENT_DEFAULT = "wwan0"
WWAN0_IF_ID_SYSFS = "/sys/bus/platform/devices/d0cf000.modem/wwan0_if_id"
PDN_STATE = "/run/mtk-imsd-sim1.pdn"
XFRM_STATE = "/run/mtk-imsd-sim1.xfrm"
CALL_FLAG = "/run/mtk-ims-call-active-1"
PORT_PAIRS = [(5100, 5101), (5102, 5103)]
RTP_BIN = "/usr/lib/device-coolpad-cpday11/mtk_volte_rtp"
SMS_LOG_MAX = 1 << 20


def configure_slot(slot: int) -> None:
    global SLOT, BRIDGE, BRIDGE_FALLBACK, CTL, CTL_COMPAT, STATE_DIR
    global LOG_PREFIX, RT_TABLE, IMS_IFNAME, PDN_STATE, XFRM_STATE
    global CALL_FLAG, PORT_PAIRS

    SLOT = 2 if slot == 2 else 1
    if SLOT == 1:
        BRIDGE = "/run/mtk-ims-bridge-sim1.sock"
        BRIDGE_FALLBACK = "/run/mtk-ims-bridge.sock"
        CTL = "/run/mtk-imsd-sim1.sock"
        CTL_COMPAT = "/run/mtk-imsd.sock"
        STATE_DIR = "/var/lib/mtk-imsd/sim1"
        LOG_PREFIX = "mtk-imsd[sim1]"
        RT_TABLE = 1403
        IMS_IFNAME = "ims0"
        PDN_STATE = "/run/mtk-imsd-sim1.pdn"
        XFRM_STATE = "/run/mtk-imsd-sim1.xfrm"
        CALL_FLAG = "/run/mtk-ims-call-active-1"
        PORT_PAIRS = [(5100, 5101), (5102, 5103)]
    else:
        BRIDGE = "/run/mtk-ims-bridge-sim2.sock"
        BRIDGE_FALLBACK = None
        CTL = "/run/mtk-imsd-sim2.sock"
        CTL_COMPAT = None
        STATE_DIR = "/var/lib/mtk-imsd/sim2"
        LOG_PREFIX = "mtk-imsd[sim2]"
        RT_TABLE = 1404
        IMS_IFNAME = "ims1"
        PDN_STATE = "/run/mtk-imsd-sim2.pdn"
        XFRM_STATE = "/run/mtk-imsd-sim2.xfrm"
        CALL_FLAG = "/run/mtk-ims-call-active-2"
        PORT_PAIRS = [(5104, 5105), (5106, 5107)]


def log(*a):
    print(f"{time.strftime('%H:%M:%S')} {LOG_PREFIX}:", *a, flush=True)


def sh(*cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout


def ip_batch(lines, check=True):
    r = subprocess.run(
        ["ip", "-force", "-batch", "-"],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
    )
    if check and r.returncode:
        raise RuntimeError(
            f"ip -batch failed ({len(lines)} commands): "
            + re.sub(r"0x[0-9a-fA-F]{16,}", "<key>", r.stderr.strip())
        )


def desktop_user():
    try:
        for d in os.listdir("/run/user"):
            if d.isdigit() and int(d) >= 1000:
                return pwd.getpwuid(int(d))
    except (OSError, KeyError):
        pass
    try:
        return pwd.getpwuid(1000)
    except KeyError:
        return None


def notify_desktop(summary, body):
    u = desktop_user()
    if not u:
        return
    try:
        subprocess.run(
            [
                "runuser", "-u", u.pw_name, "--", "env",
                f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{u.pw_uid}/bus",
                "notify-send", "-a", "VoLTE", summary, body,
            ],
            check=False,
            timeout=10,
        )
    except Exception:
        pass


def has_lib(name):
    try:
        ctypes.CDLL(name)
        return True
    except OSError:
        return False


def mask_num(s):
    return re.sub(r"(\+?\d{3})\d{4,}(\d{3})", r"\1****\2", s)


def fmt_host(addr):
    return f"[{addr}]" if ":" in addr else addr


# ---------------------------------------------------------------- modem (AT)
class Modem:
    """AT + URC access through ModemManager's mtk-ccci IMS bridge."""

    def __init__(self):
        self.sock = None
        candidates = [p for p in (BRIDGE, BRIDGE_FALLBACK) if p]
        for attempt in range(60):
            for path in candidates:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(path)
                    self.sock = s
                    break
                except OSError:
                    s.close()
            if self.sock is not None:
                break
            if attempt == 0:
                log(f"waiting for {BRIDGE}...")
            time.sleep(1)
        if self.sock is None:
            raise RuntimeError(f"timed out waiting for {BRIDGE}")
        self.wlock = threading.Lock()
        self.next_id = 0
        self.waiters = {}
        self.urc_handlers = []
        self.mo_handler = None
        self.call_handler = None
        self.mtres = queue.Queue()
        self.alive = True
        self.on_disconnect = None
        threading.Thread(target=self._reader, daemon=True).start()

    def send_line(self, line):
        with self.wlock:
            self.sock.sendall(line.encode() + b"\n")

    def _reader(self):
        try:
            self._read_lines()
        except Exception as e:
            log("bridge reader error:", repr(e))
        self.alive = False
        if self.on_disconnect:
            try:
                self.on_disconnect()
            except Exception:
                pass
        log("ModemManager bridge closed; exiting for restart")
        os._exit(3)

    def _read_lines(self):
        f = self.sock.makefile("r", encoding="utf-8", errors="replace", newline="\n")
        for line in f:
            line = line.rstrip("\n")
            kind, _, rest = line.partition(" ")
            if kind == "ATRES":
                rid, _, rest = rest.partition(" ")
                status, _, text = rest.partition(" ")
                w = self.waiters.get(rid)
                if w:
                    w[1] = (status == "OK", text.replace("\\n", "\n"))
                    w[0].set()
            elif kind == "URC":
                for fn in self.urc_handlers:
                    try:
                        fn(rest)
                    except Exception as e:
                        log("URC handler error:", repr(e))
            elif kind == "MO" and self.mo_handler:
                rid, _, hexpdu = rest.partition(" ")
                try:
                    pdu = bytes.fromhex(hexpdu)
                except ValueError:
                    self.send_line(f"MORES {rid} ERR bad PDU")
                    continue
                self.mo_handler(rid, pdu)
            elif kind == "MTRES":
                self.mtres.put(rest)
            elif kind in ("DIAL", "ANSWER", "HANGUP", "DTMF") and self.call_handler:
                rid, _, arg = rest.partition(" ")
                threading.Thread(
                    target=self.call_handler, args=(kind, rid, arg.strip()), daemon=True
                ).start()

    def at(self, cmd, timeout=90):
        self.next_id += 1
        rid = str(self.next_id)
        w = [threading.Event(), None]
        self.waiters[rid] = w
        self.send_line(f"AT {rid} {cmd}")
        if not w[0].wait(timeout + 5):
            self.waiters.pop(rid, None)
            raise RuntimeError(f"{cmd}: no answer from ModemManager")
        self.waiters.pop(rid, None)
        ok, text = w[1]
        if not ok:
            raise RuntimeError(f"{cmd}: {text}")
        return text

    def _at_digits15(self, cmd):
        for _ in range(10):
            try:
                r = self.at(cmd)
                m = re.search(r"\d{15}", r)
                if m:
                    return m.group(0)
            except Exception:
                pass
            time.sleep(2)
        raise RuntimeError(f"{cmd}: did not return 15 digits")

    def imsi(self):
        return self._at_digits15("AT+CIMI")

    def imei(self):
        return self._at_digits15("AT+CGSN")

    def smsc(self):
        try:
            m = re.search(r'\+CSCA:\s*"([^"]+)"', self.at("AT+CSCA?"))
            if m:
                num = m.group(1)
                return num if num.startswith("+") else "+" + num
        except Exception:
            pass
        return ""

    def cell_id_3gpp(self):
        """Best-effort E-UTRAN cell id for P-Access-Network-Info."""
        try:
            r = self.at("AT+CEREG?")
            m = re.search(r'\+CEREG:\s*\d+,\d+,"([0-9A-Fa-f]+)","([0-9A-Fa-f]+)"', r)
            if m:
                return m.group(1).zfill(4).upper() + m.group(2).zfill(7).upper()
        except Exception:
            pass
        return None

    def aka(self, rand, autn):
        apdu = "0088008122" + "10" + rand.hex().upper() + "10" + autn.hex().upper()
        last_sw = "0000"
        for attempt in range(2):
            resp = self._csim(apdu)
            if resp[-4:].startswith("61"):
                resp = self._csim("00C00000" + resp[-2:])
            sw, data = resp[-4:].upper(), bytes.fromhex(resp[:-4])
            if data[:1] == b"\xdb":
                i, out = 1, []
                for _ in range(3):
                    n = data[i]
                    out.append(data[i + 1:i + 1 + n])
                    i += 1 + n
                return {"res": out[0], "ck": out[1], "ik": out[2]}
            if data[:1] == b"\xdc":
                return {"auts": data[2:2 + data[1]]}
            last_sw = sw
            if attempt == 0 and sw in ("6F00", "6985", "6A88"):
                log(f"USIM AUTHENTICATE transient SW {sw}; retrying once")
                time.sleep(0.5)
                continue
            break
        raise RuntimeError(f"USIM AUTHENTICATE failed: SW {last_sw}")

    def _csim(self, apdu):
        r = self.at(f'AT+CSIM={len(apdu)},"{apdu}"')
        return r.split('"')[1]


# ---------------------------------------------------------------- IMS PDN
def dec_ip(raw):
    raw = raw.strip().strip('"')
    if not raw:
        return None
    parts = raw.split(".")
    if len(parts) == 16 and all(p.isdigit() for p in parts):
        return socket.inet_ntop(socket.AF_INET6, bytes(int(x) for x in parts))
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return raw
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def is_ipv6(addr):
    return bool(addr and ":" in addr)


class Pdn:
    """Manages the dedicated IMS PDN on mainline wwan1 (DPMAIF net_if)."""

    def __init__(self, modem):
        self.m = modem
        self.ifname = IMS_IFNAME
        self.addr = None
        self.family = socket.AF_INET6
        self.pcscf = []
        self.eif = queue.Queue(maxsize=32)
        self.eif_id = None
        self._waiting_eif = False
        self.reused_pdn = False
        self.ims_cids = []
        self.on_lost = None
        modem.urc_handlers.append(self._on_urc)

    def _on_urc(self, line):
        if self.addr and (
            re.search(r"\+CGEV:\s*(?:NW|ME)\s+DETACH\b", line)
            or re.search(r"\+MTKREG:\s*0\b", line)
        ):
            log(f"modem LTE detached ({line.strip()}); invalidating IMS bearer")
            self.invalidate()
            if self.on_lost:
                self.on_lost()
            return
        m = re.search(
            r'\+EIF:\s*(\d+),\s*"?(ifup|ifdown)"?(?:,\s*(\d+))?(?:,\s*"([^"]*)")?',
            line,
        )
        if not m:
            return
        eid, ev = int(m.group(1)), m.group(2)
        atype = m.group(3)
        ip_str = m.group(4) or ""
        if self._waiting_eif:
            try:
                self.eif.put_nowait((eid, ev, atype, ip_str))
            except queue.Full:
                pass
        if ev == "ifdown" and self.eif_id is not None and eid == self.eif_id:
            log(f"IMS bearer {self.ifname} (EIF {eid}) went down")
            self.invalidate()
            if self.on_lost:
                self.on_lost()

    def invalidate(self):
        self.addr = None
        self.eif_id = None
        try:
            os.unlink(PDN_STATE)
        except OSError:
            pass

    def contrdp(self):
        """Return (pcscf_list, local_addrs, ims_cids) for the active 'ims' PDN."""
        pcscf_v6, pcscf_v4 = [], []
        local_v6, local_v4 = [], []
        ims_cids = []
        try:
            out = self.m.at("AT+CGCONTRDP")
        except Exception:
            return [], [], []
        for chunk in out.split("+CGCONTRDP:"):
            f = [x.strip().strip('"') for x in chunk.split(",")]
            if len(f) < 4:
                continue
            apn = f[2].lower()
            if apn != "ims" and not apn.startswith("ims."):
                continue
            if f[0].isdigit():
                cid = int(f[0])
                if cid not in ims_cids:
                    ims_cids.append(cid)
            # f[3] is local_addr[.subnet_mask]
            raw_loc = f[3].split(".")[0:16] if f[3].count(".") >= 15 else f[3].split(".")[0:4]
            loc = dec_ip(".".join(raw_loc)) if raw_loc else None
            if loc:
                (local_v6 if is_ipv6(loc) else local_v4).append(loc)
            # f[7], f[8] are P-CSCF primary & secondary
            for idx in (7, 8):
                if len(f) > idx and f[idx]:
                    ip = dec_ip(f[idx])
                    if ip:
                        (pcscf_v6 if is_ipv6(ip) else pcscf_v4).append(ip)
        # Prefer IPv6 if available, else IPv4
        if pcscf_v6:
            return pcscf_v6, local_v6, ims_cids
        return pcscf_v4, local_v4, ims_cids

    def _deactivate_cids(self, cids):
        for cid in cids:
            try:
                log(f"deactivating stale IMS PDN cid {cid}")
                self.m.at(f"AT+EAPNACT=0,{cid}", timeout=30)
            except Exception as e:
                log(f"AT+EAPNACT=0,{cid} failed: {e}")
        sh("ip", "-6", "rule", "del", "priority", str(RT_TABLE), check=False)
        sh("ip", "rule", "del", "priority", str(RT_TABLE), check=False)
        sh("ip", "link", "del", self.ifname, check=False)
        self.ims_cids = []
        self.reused_pdn = False
        self.invalidate()

    @staticmethod
    def _wwan_parent():
        try:
            for name in sorted(os.listdir("/sys/class/wwan")):
                uev = f"/sys/class/wwan/{name}/uevent"
                if os.path.isfile(uev) and "DEVTYPE=wwan_dev" in open(uev).read():
                    return name
        except OSError:
            pass
        return WWAN_PARENT_DEFAULT

    def _ensure_ims_if(self, net_if):
        """Ensure ims0/ims1 exists on mainline mtk_ccci_dpmaif for net_if without
        destroying an already-configured interface (preserving IPv6 SLAAC)."""
        existing = sh("ip", "-d", "link", "show", "dev", self.ifname, check=False)
        if existing and re.search(rf"\blinkid\s+{net_if}\b", existing):
            if "UP" not in existing.splitlines()[0]:
                sh("ip", "link", "set", self.ifname, "mtu", "1400")
                sh("ip", "link", "set", self.ifname, "up")
            return

        # Avoid colliding with idle data links (wwan0/wwan1) on the same net_if
        for data_if, fallback_sysfs in (("wwan0", WWAN0_IF_ID_SYSFS), ("wwan1", None)):
            sysfs = f"/sys/class/net/{data_if}/mtk_if_id"
            if not os.path.exists(sysfs):
                sysfs = fallback_sysfs
            if not sysfs or not os.path.exists(sysfs):
                continue
            try:
                cur_id = int(open(sysfs).read().strip())
                if cur_id == net_if:
                    st = sh("ip", "link", "show", "dev", data_if, check=False)
                    if "state UP" not in st:
                        for park in (20, 19, 18, 17):
                            if park == net_if:
                                continue
                            try:
                                with open(sysfs, "w") as f:
                                    f.write(str(park))
                                log(f"parked idle {data_if} on net_if {park} to free net_if {net_if} for {self.ifname}")
                                break
                            except OSError:
                                continue
            except (OSError, ValueError):
                pass

        # Recreate dedicated IMS link cleanly for this net_if
        parent = self._wwan_parent()
        sh("ip", "link", "del", self.ifname, check=False)
        sh(
            "ip", "link", "add", "dev", self.ifname,
            "parentdev", parent, "type", "wwan", "linkid", str(net_if),
        )
        sh("ip", "link", "set", self.ifname, "mtu", "1400")
        sh("ip", "link", "set", self.ifname, "up")

    def up(self):
        pcscf, locals_, ims_cids = self.contrdp()
        eif_ip = None
        reused_pdn = False
        if pcscf:
            self.eif_id = self._load_saved_eif()
            if self.eif_id is None and ims_cids:
                # Active IMS PDN with unknown EIF id: reset cleanly instead of failing forever
                self._deactivate_cids(ims_cids)
                pcscf, locals_, ims_cids = [], [], []
            else:
                reused_pdn = True

        if not pcscf:
            # Avoid hammering AT+EAPNACT while modem RF is disabled (CFUN=0/4) or detached.
            try:
                cfun = self.m.at("AT+CFUN?", timeout=10)
            except Exception:
                cfun = ""
            cm = re.search(r"\+CFUN:\s*(\d+)", cfun)
            if cm and cm.group(1) != "1":
                raise RuntimeError(f"modem RF disabled (CFUN={cm.group(1)})")
            try:
                cgatt = self.m.at("AT+CGATT?", timeout=10)
            except Exception:
                cgatt = ""
            gm = re.search(r"\+CGATT:\s*(\d+)", cgatt)
            if gm and gm.group(1) != "1":
                raise RuntimeError(f"waiting for packet attach (CGATT={gm.group(1)})")
            log("bringing up IMS PDN")
            # Suppress MOLY's internal +EIMSPDN timer (~150s detach when host owns IMS PDN).
            try:
                self.m.at('AT+EIMSPDN="onoff",0', timeout=10)
            except Exception:
                pass
            # MOLY requires volte_en=1 for IMS PDN activation; disable ViLTE/VoWiFi
            # (1,0,0,0,1,1) and disarm on registration failure so CS fallback never
            # asserts in MOLY VDM. Override via MTK_IMSD_EIMSCFG if needed.
            eimscfg = os.environ.get("MTK_IMSD_EIMSCFG", "1,0,0,0,1,1")
            self.m.at(f"AT+EIMSCFG={eimscfg}")
            self.m.at("AT+EIMS=1")
            for opt_cmd in ("AT+CIREG=2", 'AT+EDRETRY=1,"ims"'):
                try:
                    self.m.at(opt_cmd, timeout=10)
                except Exception:
                    pass
            while not self.eif.empty():
                self.eif.get_nowait()
            self._waiting_eif = True
            try:
                self.m.at('AT+EAPNACT=1,"ims","ims",0', timeout=90)
                eif = None
                ack_type = 3
                end = time.time() + 20
                while time.time() < end:
                    try:
                        i, ev, typ, ip_str = self.eif.get(timeout=1)
                    except queue.Empty:
                        continue
                    if ev == "ifup":
                        eif = i
                        if typ in ("1", "2", "3"):
                            ack_type = int(typ)
                        if ip_str:
                            eif_ip = ip_str
                        break
            finally:
                self._waiting_eif = False
            if eif is None:
                raise RuntimeError("no +EIF indication for IMS PDN")
            self.m.at(f'AT+EIF={eif},"ifst","up",{ack_type}')
            self.eif_id = eif
            with open(PDN_STATE, "w") as f:
                f.write(str(eif))
            pcscf, locals_, ims_cids = self.contrdp()

        if self.eif_id is None:
            raise RuntimeError("IMS PDN active but EIF id unknown; restart ModemManager")

        net_if = self.eif_id % 100
        self._ensure_ims_if(net_if)
        self.pcscf = pcscf
        if not self.pcscf:
            raise RuntimeError("IMS PDN up but +CGCONTRDP returned no P-CSCF")

        want_v6 = is_ipv6(self.pcscf[0])
        self.family = socket.AF_INET6 if want_v6 else socket.AF_INET

        if want_v6:
            # Allow SLAAC or configure static /64 from +CGCONTRDP / +EIF
            addr = None
            for _ in range(15):
                a = self.global_addrs()
                if a:
                    addr = a[0]
                    break
                time.sleep(1)
            if not addr:
                cand = next((x for x in locals_ if is_ipv6(x)), None) or (
                    eif_ip if is_ipv6(eif_ip) else None
                )
                if cand:
                    sh("ip", "-6", "addr", "replace", f"{cand}/64", "dev", self.ifname)
                    addr = cand
            if not addr:
                if reused_pdn and ims_cids:
                    # Stale IMS PDN lost its IPv6 RA; deactivate so next retry gets a fresh RA
                    self._deactivate_cids(ims_cids)
                raise RuntimeError(f"no IPv6 address on {self.ifname}")
            self.addr = addr
            sh("ip", "-6", "route", "replace", "default", "dev", self.ifname, "table", str(RT_TABLE))
            sh("ip", "-6", "rule", "del", "priority", str(RT_TABLE), check=False)
            sh("ip", "-6", "rule", "add", "from", self.addr, "table", str(RT_TABLE), "priority", str(RT_TABLE))
        else:
            cand = next((x for x in locals_ if not is_ipv6(x)), None) or (
                eif_ip if (eif_ip and not is_ipv6(eif_ip)) else None
            )
            if not cand:
                raise RuntimeError(f"no IPv4 address on {self.ifname}")
            self.addr = cand
            sh("ip", "addr", "replace", f"{self.addr}/32", "dev", self.ifname)
            sh("ip", "route", "replace", "default", "dev", self.ifname, "table", str(RT_TABLE))
            sh("ip", "rule", "del", "priority", str(RT_TABLE), check=False)
            sh("ip", "rule", "add", "from", self.addr, "table", str(RT_TABLE), "priority", str(RT_TABLE))

        self.reused_pdn = reused_pdn
        self.ims_cids = list(ims_cids)
        log(f"IMS PDN ready on {self.ifname} (net_if={net_if}) addr={self.addr} P-CSCF={self.pcscf}")

    def global_addrs(self):
        if self.family == socket.AF_INET6:
            out = sh("ip", "-6", "addr", "show", "dev", self.ifname, check=False)
            return re.findall(r"inet6 ([0-9a-f:]+)/\d+ scope global", out)
        out = sh("ip", "-4", "addr", "show", "dev", self.ifname, check=False)
        return re.findall(r"inet ([0-9.]+)/\d+", out)

    def _load_saved_eif(self):
        try:
            return int(open(PDN_STATE).read().strip())
        except (OSError, ValueError):
            return None


# ---------------------------------------------------------------- IPsec (XFRM)
class IPsec:
    """ESP transport SAs for 3GPP sec-agree (RFC 3329 / TS 33.203)."""

    def __init__(self):
        self.active = []
        self._cleanup_previous()

    @staticmethod
    def _del_cmds(handle):
        sas, pols = handle
        cmds = []
        for src, sp, dst, dp, d, _ in pols:
            for proto in ("udp", "tcp"):
                cmds.append(
                    f"xfrm policy del src {src} dst {dst} proto {proto} "
                    f"sport {sp} dport {dp} dir {d}"
                )
        for src, dst, spi in sas:
            cmds.append(f"xfrm state del src {src} dst {dst} proto esp spi {spi}")
        return cmds

    def _save(self):
        try:
            with open(XFRM_STATE + ".tmp", "w") as f:
                json.dump(self.active, f)
            os.replace(XFRM_STATE + ".tmp", XFRM_STATE)
        except OSError as e:
            log("cannot record xfrm state:", e)

    def _cleanup_previous(self):
        try:
            old = json.load(open(XFRM_STATE))
        except (OSError, ValueError):
            return
        cmds = [c for h in old for c in self._del_cmds(h)]
        if cmds:
            ip_batch(cmds, check=False)
        try:
            os.unlink(XFRM_STATE)
        except OSError:
            pass

    def setup(self, ue, pc, ue_c, ue_s, pc_c, pc_s, spi_uc, spi_us, spi_pc, spi_ps,
              ik, ck, alg="hmac-sha-1-96", ealg="null"):
        if alg == "hmac-md5-96":
            auth_spec = f"auth-trunc hmac(md5) 0x{ik.hex()} 96"
        else:
            auth_spec = f"auth-trunc hmac(sha1) 0x{(ik + b'\x00' * 4).hex()} 96"

        if ealg == "aes-cbc":
            enc_spec = f"enc cbc(aes) 0x{ck.hex()}"
        elif ealg == "des-ede3-cbc":
            enc_spec = f"enc cbc(des3_ede) 0x{(ck + ck[:8]).hex()}"
        else:
            enc_spec = 'enc cipher_null ""'

        sas = [
            (ue, pc, spi_ps),
            (ue, pc, spi_pc),
            (pc, ue, spi_us),
            (pc, ue, spi_uc),
        ]
        pols = [
            (ue, ue_c, pc, pc_s, "out", spi_ps),
            (ue, ue_s, pc, pc_c, "out", spi_pc),
            (pc, pc_c, ue, ue_s, "in", spi_us),
            (pc, pc_s, ue, ue_c, "in", spi_uc),
        ]
        handle = [[list(x) for x in sas], [list(x) for x in pols]]
        self.active.append(handle)
        self._save()
        cmds = [
            f"xfrm state add src {src} dst {dst} proto esp spi {spi} mode transport "
            f"{auth_spec} {enc_spec}"
            for src, dst, spi in sas
        ]
        for src, sp, dst, dp, d, spi in pols:
            for proto in ("udp", "tcp"):
                cmds.append(
                    f"xfrm policy add src {src} dst {dst} proto {proto} "
                    f"sport {sp} dport {dp} dir {d} "
                    f"tmpl src {src} dst {dst} proto esp spi {spi} mode transport"
                )
        try:
            ip_batch(cmds)
        except Exception:
            self.remove(handle)
            raise
        return handle

    def remove(self, handle):
        if handle in self.active:
            self.active.remove(handle)
        ip_batch(self._del_cmds(handle), check=False)
        self._save()

    def flush_old(self, keep=1):
        while len(self.active) > keep:
            self.remove(self.active[0])

    def flush_all(self):
        self.flush_old(keep=0)


# ---------------------------------------------------------------- SIP & SDP
def parse_sip(data):
    raw = data if isinstance(data, bytes) else data.encode()
    sep = raw.find(b"\r\n\r\n")
    head_bytes = raw[:sep] if sep >= 0 else raw
    body = raw[sep + 4:] if sep >= 0 else b""
    lines = head_bytes.decode("utf-8", errors="replace").split("\r\n")
    start = lines[0]
    hdrs = []
    for ln in lines[1:]:
        if ln[:1] in (" ", "\t") and hdrs:
            hdrs[-1] = (hdrs[-1][0], hdrs[-1][1] + " " + ln.strip())
        elif ":" in ln:
            k, v = ln.split(":", 1)
            hdrs.append((k.strip().lower(), v.strip()))
    short = {
        "v": "via", "f": "from", "t": "to", "i": "call-id",
        "m": "contact", "l": "content-length", "c": "content-type",
    }
    hdrs = [(short.get(k, k), v) for k, v in hdrs]
    msg = {"start": start, "hdrs": hdrs, "body": body}
    if start.startswith("SIP/2.0"):
        msg["code"] = int(start.split()[1])
    else:
        msg["method"] = start.split()[0]
    return msg


def h(msg, name):
    for k, v in msg["hdrs"]:
        if k == name:
            return v
    return None


def hall(msg, name):
    return [v for k, v in msg["hdrs"] if k == name]


def branch():
    return "z9hG4bK%016x" % random.getrandbits(64)


def tag():
    return "%08x" % random.getrandbits(32)


def supported_codecs():
    """Return ordered list of locally supported VoLTE audio codecs."""
    out = []
    if has_lib("libopencore-amrwb.so.0") and has_lib("libvo-amrwbenc.so.0"):
        out.append(("amr-wb", 97, 16000, 1))
        out.append(("amr-wb", 98, 16000, 0))
    if has_lib("libopencore-amrnb.so.0"):
        out.append(("amr-nb", 99, 8000, 1))
        out.append(("amr-nb", 100, 8000, 0))
    out.append(("pcmu", 0, 8000, 1))
    out.append(("pcma", 8, 8000, 1))
    return out


def build_sdp(local_ip, rtp_port, codecs=None, dtmf_pt=101,
              sess_id=None, sess_ver=None, direction="sendrecv", precond=False):
    ip_ver = "IP6" if is_ipv6(local_ip) else "IP4"
    raw_codecs = codecs or supported_codecs()
    dedup = []
    used_pts = set()
    used_specs = set()
    for c in raw_codecs:
        spec = (c[0], c[3])
        if c[1] not in used_pts and spec not in used_specs:
            dedup.append(c)
            used_pts.add(c[1])
            used_specs.add(spec)
    if dtmf_pt in used_pts:
        for cand in (101, 105, 106, 107, 120):
            if cand not in used_pts:
                dtmf_pt = cand
                break
    sid = int(time.time()) if sess_id is None else sess_id
    sver = sid if sess_ver is None else sess_ver
    pts = [str(c[1]) for c in dedup] + [str(dtmf_pt)]
    lines = [
        "v=0",
        f"o=mtk-imsd {sid} {sver} IN {ip_ver} {local_ip}",
        "s=VoLTE",
        f"c=IN {ip_ver} {local_ip}",
        "b=AS:49",
        "t=0 0",
        f"m=audio {rtp_port} RTP/AVP {' '.join(pts)}",
        "b=AS:49",
    ]
    for name, pt, rate, oa in dedup:
        if name == "amr-wb":
            lines.append(f"a=rtpmap:{pt} AMR-WB/{rate}")
            lines.append(f"a=fmtp:{pt} mode-change-capability=2;max-red=0;octet-align={oa}")
        elif name == "amr-nb":
            lines.append(f"a=rtpmap:{pt} AMR/{rate}")
            lines.append(f"a=fmtp:{pt} mode-change-capability=2;max-red=0;octet-align={oa}")
        elif name == "pcmu":
            lines.append(f"a=rtpmap:{pt} PCMU/8000")
        elif name == "pcma":
            lines.append(f"a=rtpmap:{pt} PCMA/8000")
    lines.append(f"a=rtpmap:{dtmf_pt} telephone-event/8000")
    lines.append(f"a=fmtp:{dtmf_pt} 0-15")
    if precond:
        lines += [
            "a=curr:qos local sendrecv",
            "a=curr:qos remote sendrecv",
            "a=des:qos mandatory local sendrecv",
            "a=des:qos optional remote sendrecv",
        ]
    lines.append("a=ptime:20")
    lines.append("a=maxptime:240")
    lines.append(f"a={direction}")
    return ("\r\n".join(lines) + "\r\n").encode()


def parse_remote_sdp(body, allow_zero_port=False):
    """Extract remote IP, audio port, direction, preconditions, and best codec."""
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
    sess_ip, audio_ip = None, None
    rport = None
    in_audio = False
    seen_media = False
    offered_pts = []
    rtpmap = {}
    fmtp = {}
    sess_dir = "sendrecv"
    audio_dir = None
    precond = False
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("c=IN "):
            parts = ln.split()
            if len(parts) >= 3:
                ip_val = parts[2].split("/")[0]
                if in_audio:
                    audio_ip = ip_val
                elif not seen_media:
                    sess_ip = ip_val
        elif ln.startswith("m=audio "):
            in_audio = True
            seen_media = True
            parts = ln.split()
            rport = int(parts[1])
            offered_pts = [int(p) for p in parts[3:] if p.isdigit()]
        elif ln.startswith("m="):
            in_audio = False
            seen_media = True
        elif ln in ("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"):
            dval = ln[2:]
            if in_audio:
                audio_dir = dval
            elif not seen_media:
                sess_dir = dval
        elif in_audio and (ln.startswith("a=curr:qos") or ln.startswith("a=des:qos")):
            precond = True
        elif in_audio and ln.startswith("a=rtpmap:"):
            m = re.match(r"a=rtpmap:(\d+)\s+([^/\s]+)/(\d+)", ln)
            if m:
                rtpmap[int(m.group(1))] = (m.group(2).lower(), int(m.group(3)))
        elif in_audio and ln.startswith("a=fmtp:"):
            m = re.match(r"a=fmtp:(\d+)\s+(.*)", ln)
            if m:
                fmtp[int(m.group(1))] = m.group(2).lower()

    rip = audio_ip or sess_ip
    if not rip or rport is None or (rport <= 0 and not allow_zero_port):
        return None

    dtmf_pt = 101
    for pt in offered_pts:
        nm, _ = rtpmap.get(pt, ("", 0))
        if nm == "telephone-event":
            dtmf_pt = pt
            break

    have_wb = has_lib("libopencore-amrwb.so.0") and has_lib("libvo-amrwbenc.so.0")
    have_nb = has_lib("libopencore-amrnb.so.0")

    def match_pt(want_name, want_oa=None):
        for pt in offered_pts:
            if pt == 0 and want_name == "pcmu":
                return ("pcmu", 0, 8000, 1)
            if pt == 8 and want_name == "pcma":
                return ("pcma", 8, 8000, 1)
            nm, rate = rtpmap.get(pt, ("", 0))
            if nm == want_name:
                oa = 1 if "octet-align=1" in fmtp.get(pt, "") else 0
                if want_oa is None or oa == want_oa:
                    cname = "amr-wb" if nm == "amr-wb" else ("amr-nb" if nm == "amr" else nm)
                    return (cname, pt, rate, oa)
        return None

    chosen = None
    if have_wb:
        chosen = match_pt("amr-wb", 1) or match_pt("amr-wb", 0)
    if not chosen and have_nb:
        chosen = match_pt("amr", 1) or match_pt("amr", 0)
    if not chosen:
        chosen = match_pt("pcmu") or match_pt("pcma")
    if not chosen:
        return None
    return {
        "ip": rip,
        "port": rport,
        "codec": chosen,
        "dtmf_pt": dtmf_pt,
        "direction": audio_dir or sess_dir,
        "precond": precond,
    }


def extract_phone_number(uri):
    if not uri:
        return "-"
    s = uri.strip()
    if s.lower().startswith("tel:"):
        s = s[4:]
    elif s.lower().startswith("sip:") or s.lower().startswith("sips:"):
        s = s.split(":", 1)[1]
    s = s.split(";", 1)[0].split("@", 1)[0].strip()
    return s or "-"


# ---------------------------------------------------------------- IMS client
class CallSession:
    def __init__(self, call_id, remote_uri, direction, display_number=None):
        self.call_id = call_id
        self.remote_uri = remote_uri
        self.display_number = display_number or extract_phone_number(remote_uri)
        self.direction = direction  # "mo" | "mt"
        self.state = "dialing" if direction == "mo" else "ringing"
        self.local_tag = tag()
        self.remote_tag = ""
        self.remote_contact = remote_uri
        self.route_set = []
        self.cseq = 1
        self.local_rtp_port = random.randrange(20000, 40000, 2)
        self.sdp_sess_id = int(time.time())
        self.sdp_ver = self.sdp_sess_id
        self.invite_req = None
        self.invite_send = None
        self.invite_branch = None
        self.invite_from = None
        self.invite_to = None
        self.rseq = 0
        self.ack_ev = threading.Event()
        self.remote_sdp = None
        self.rtp_proc = None
        self.rtp_spec = None


class Ims:
    def __init__(self):
        self.m = Modem()
        self.pdn = Pdn(self.m)
        self.ipsec = IPsec()
        self.imsi = self.m.imsi()
        self.imei = self.m.imei()
        mcc, mnc = self.imsi[:3], self.imsi[3:5].zfill(3)
        self.domain = f"ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org"
        self.impi = f"{self.imsi}@{self.domain}"
        self.impu = f"sip:{self.imsi}@{self.domain}"
        self.instance = f"urn:gsma:imei:{self.imei[:8]}-{self.imei[8:14]}-0"
        self.smsc = self.m.smsc()
        self.callid = "%016x@advanx1" % random.getrandbits(64)
        self.cseq = 0
        self.ports = list(PORT_PAIRS)
        self.pi = 0
        self.registered = False
        self.expires = 600000
        self.assoc = []
        self.service_route = []
        self.mr = random.randint(0, 255)
        self.pending = {}       # branch -> [Event, list_of_responses]
        self.sock_c = self.sock_s = None
        self.socks = []
        self.extra_socks = []
        self._rx_wake_r, self._rx_wake_w = os.pipe()
        os.set_blocking(self._rx_wake_r, False)
        os.set_blocking(self._rx_wake_w, False)
        self._rx_synced = threading.Event()
        self.wake = threading.Event()
        self.concat = {}
        self.work = queue.Queue()
        self.mo_wait = {}
        self.mr_lock = threading.Lock()
        self.seen = {}
        self.peers = {}
        self.tcp_slots = threading.BoundedSemaphore(8)
        self.last_reg = None
        self.call = None
        self.call_lock = threading.Lock()
        self.pcscf = None
        self.pc_s = 5060
        self.ue_c, self.ue_s = self.ports[0]
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)

    # -------- transport
    def _new_sockets(self, pc, ps):
        af = self.pdn.family
        c = socket.socket(af, socket.SOCK_DGRAM)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c.bind((self.pdn.addr, pc))
        sv = socket.socket(af, socket.SOCK_DGRAM)
        sv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sv.bind((self.pdn.addr, ps))
        t = socket.socket(af, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((self.pdn.addr, ps))
        t.listen(4)
        return [c, sv, t]

    def _wake_rx(self, wait=False):
        if wait:
            self._rx_synced.clear()
        try:
            os.write(self._rx_wake_w, b"w")
        except OSError:
            pass
        if wait:
            self._rx_synced.wait(0.5)

    def _close(self, socks):
        for x in socks or []:
            self.peers.pop(x, None)
            try:
                x.close()
            except OSError:
                pass

    def send_request(self, raw, dest, timeout=10, sock=None, on_provisional=None):
        raw_b = raw.encode() if isinstance(raw, str) else raw
        b = re.search(rb"branch=([^;\r\n]+)", raw_b).group(1).decode()
        ev = threading.Event()
        q = queue.Queue()
        self.pending[b] = (ev, q)
        (sock or self.sock_c).sendto(raw_b, dest)
        final = None
        end = time.time() + timeout
        while time.time() < end:
            try:
                r = q.get(timeout=max(0.05, end - time.time()))
            except queue.Empty:
                continue
            if r["code"] < 200:
                if on_provisional:
                    on_provisional(r)
                continue
            final = r
            break
        self.pending.pop(b, None)
        return final

    def _dispatch(self, data, send, requests_ok=True):
        if not data.strip():
            return
        try:
            msg = parse_sip(data)
        except Exception as e:
            log("unparsable SIP:", e)
            return
        if "code" in msg:
            b = re.search(r"branch=([^;\s,]+)", h(msg, "via") or "")
            w = self.pending.get(b.group(1)) if b else None
            if w:
                w[1].put(msg)
                w[0].set()
        elif not requests_ok:
            log(f"dropping {msg['method']} on unprotected port")
        else:
            try:
                self.on_request(msg, send)
            except Exception as e:
                log("request handling error:", repr(e))

    def _tcp_conn(self, conn):
        buf = b""
        conn.settimeout(600)
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 1 << 20:
                    return
                while b"\r\n\r\n" in buf:
                    head, _, rest = buf.partition(b"\r\n\r\n")
                    m = re.search(rb"(?im)^(?:content-length|l)\s*:\s*(\d+)", head)
                    n = int(m.group(1)) if m else 0
                    if len(rest) < n:
                        break
                    self._dispatch(head + b"\r\n\r\n" + rest[:n], conn.sendall)
                    buf = rest[n:]
        except OSError:
            pass
        finally:
            conn.close()
            self.tcp_slots.release()

    def _peer_ok(self, sock, addr):
        ok = (addr[0], addr[1]) in self.peers.get(sock, ())
        if not ok:
            log(f"dropping packet from unexpected peer {fmt_host(addr[0])}:{addr[1]}")
        return ok

    def rx_loop(self):
        while True:
            socks = [x for x in (self.socks or []) + (self.extra_socks or []) if x.fileno() >= 0]
            try:
                rd, _, _ = select.select([self._rx_wake_r] + socks, [], [], 1.0)
            except (OSError, ValueError):
                time.sleep(0.05)
                continue
            for x in rd:
                if x == self._rx_wake_r:
                    try:
                        while os.read(self._rx_wake_r, 64):
                            pass
                    except OSError:
                        pass
                    self._rx_synced.set()
                    continue
                try:
                    if x.type == socket.SOCK_STREAM:
                        conn, addr = x.accept()
                        if not self._peer_ok(x, addr) or not self.tcp_slots.acquire(blocking=False):
                            conn.close()
                            continue
                        threading.Thread(target=self._tcp_conn, args=(conn,), daemon=True).start()
                        continue
                    data, addr = x.recvfrom(65535)
                except OSError:
                    continue
                if not self._peer_ok(x, addr):
                    continue
                self._dispatch(
                    data,
                    lambda b, x=x, addr=addr: x.sendto(b, addr),
                    requests_ok=(addr[1] != 5060 or not self.ipsec.active),
                )

    def worker_loop(self):
        while True:
            fn, args = self.work.get()
            try:
                fn(*args)
            except Exception as e:
                log("worker error:", repr(e))

    # -------- registration
    def register(self):
        self.pdn.up()
        last = None
        all_no_reply = True
        for pcscf in self.pdn.pcscf:
            if not self.pdn.addr:
                raise RuntimeError("IMS bearer lost during registration")
            try:
                self._register_via(pcscf)
                return
            except Exception as e:
                last = e
                if "initial REGISTER: None" not in str(e):
                    all_no_reply = False
                log(f"P-CSCF {pcscf}: {e!r}")
        if all_no_reply and self.pdn.ims_cids:
            log("all P-CSCFs timed out on current IMS PDN; deactivating stale IMS PDN for clean retry")
            self.pdn._deactivate_cids(list(self.pdn.ims_cids))
        raise last or RuntimeError("no P-CSCF")

    def _register_via(self, pcscf):
        ue_c, ue_s = self.ports[self.pi]
        new = self._new_sockets(ue_c, ue_s)
        self.extra_socks = new
        self._wake_rx()
        sock_c = new[0]
        self.peers[sock_c] = {(pcscf, 5060)}
        handle = None
        try:
            spi_uc = random.randint(0x10000, 0x7FFFFFFF)
            spi_us = random.randint(0x10000, 0x7FFFFFFF)
            # Advertise standard 3GPP TS 33.203 algorithms (null + aes-cbc, sha1 + md5)
            sec_client = ", ".join([
                f"ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c={spi_uc};spi-s={spi_us};port-c={ue_c};port-s={ue_s}",
                f"ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c={spi_uc};spi-s={spi_us};port-c={ue_c};port-s={ue_s}",
                f"ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c={spi_uc};spi-s={spi_us};port-c={ue_c};port-s={ue_s}",
                f"ipsec-3gpp;alg=hmac-md5-96;ealg=aes-cbc;spi-c={spi_uc};spi-s={spi_us};port-c={ue_c};port-s={ue_s}",
            ])
            uri = f"sip:{self.domain}"
            auth = None
            for _attempt in range(3):
                r = self.send_request(
                    self._register_msg(ue_c, ue_s, sec_client, auth=auth),
                    (pcscf, 5060),
                    sock=sock_c,
                )
                if not r or r["code"] != 401:
                    raise RuntimeError(f"initial REGISTER: {r and r['start']}")
                www = h(r, "www-authenticate")
                nonce = re.search(r'nonce="([^"]+)"', www).group(1)
                realm = re.search(r'realm="([^"]+)"', www).group(1)
                qop_m = re.search(r'qop="([^"]+)"', www)
                qop = "auth" if (qop_m and "auth" in qop_m.group(1).split(",")) else None
                raw = base64.b64decode(nonce)
                aka = self.m.aka(raw[:16], raw[16:32])
                if "auts" not in aka:
                    break
                log("AKA sequence out of sync: sending AUTS")
                auth = build_digest_auth(
                    self.impi, realm, nonce, b"", "REGISTER", uri, qop=qop,
                    auts=base64.b64encode(aka["auts"]).decode(),
                )
            else:
                raise RuntimeError("AKA resynchronisation did not converge")

            offers = [x.strip() for v in hall(r, "security-server") for x in v.split(",") if x.strip()]
            ss = ", ".join(offers) if offers else None
            if offers:
                sv = pick_sec_offer(offers)
                pc_c, pc_s = int(sv["port-c"]), int(sv["port-s"])
                for x in new:
                    self.peers[x] = {(pcscf, pc_c), (pcscf, pc_s)}
                handle = self.ipsec.setup(
                    self.pdn.addr, pcscf, ue_c, ue_s, pc_c, pc_s,
                    spi_uc, spi_us, int(sv["spi-c"]), int(sv["spi-s"]),
                    aka["ik"], aka["ck"],
                    alg=sv.get("alg", "hmac-sha-1-96"),
                    ealg=sv.get("ealg", "null"),
                )
            else:
                pc_s = 5060
                for x in new:
                    self.peers[x] = {(pcscf, 5060)}

            auth = build_digest_auth(self.impi, realm, nonce, aka["res"], "REGISTER", uri, qop=qop)
            r = self.send_request(
                self._register_msg(ue_c, ue_s, sec_client if offers else None, auth=auth, sec_verify=ss),
                (pcscf, pc_s),
                sock=sock_c,
            )
            if not r or r["code"] != 200:
                raise RuntimeError(f"protected REGISTER: {r and r['start']}")
        except Exception:
            if handle:
                self.ipsec.remove(handle)
            self.extra_socks = []
            self._wake_rx(wait=True)
            self._close(new)
            self.pi ^= 1
            raise

        old = self.socks
        self.pcscf, self.pc_s, self.ue_c, self.ue_s = pcscf, pc_s, ue_c, ue_s
        self.sock_c, self.sock_s = new[0], new[1]
        self.socks = new
        self.extra_socks = []
        self.pi ^= 1
        self._wake_rx(wait=True)
        self._close(old)
        self.ipsec.flush_old(keep=1)
        self.last_reg = (pcscf, new[0], ue_c, ue_s, pc_s, sec_client, auth, ss)
        self.registered = True
        self.m.send_line("REG 1")
        self.assoc = [re.sub(r"[<>]", "", x.strip()) for v in hall(r, "p-associated-uri") for x in v.split(",")]
        self.service_route = [x.strip() for v in hall(r, "service-route") for x in v.split(",")]
        exp = None
        for v in hall(r, "contact"):
            m = re.search(r"expires=(\d+)", v)
            if m:
                exp = int(m.group(1))
        self.expires = exp or int(h(r, "expires") or 3600)
        log(f"REGISTERED via {pcscf} for {self.expires}s; identities {self._mask(self.assoc)}")

    def on_bearer_lost(self):
        self.registered = False
        self._teardown_call()
        try:
            self.m.send_line("REG 0")
        except OSError:
            pass
        self.wake.set()

    def deregister(self):
        if not self.registered or not self.last_reg:
            return
        pcscf, sock, ue_c, ue_s, pc_s, _sc, auth, ss = self.last_reg
        self.registered = False
        try:
            raw = self._register_msg(ue_c, ue_s, None, auth=auth, sec_verify=ss, expires=0)
            r = self.send_request(raw, (pcscf, pc_s), timeout=3, sock=sock)
            if r and r["code"] == 401:
                www = h(r, "www-authenticate")
                nonce = re.search(r'nonce="([^"]+)"', www).group(1)
                realm = re.search(r'realm="([^"]+)"', www).group(1)
                qop_m = re.search(r'qop="([^"]+)"', www)
                qop = "auth" if (qop_m and "auth" in qop_m.group(1).split(",")) else None
                nr = base64.b64decode(nonce)
                aka = self.m.aka(nr[:16], nr[16:32])
                auth = build_digest_auth(self.impi, realm, nonce, aka["res"], "REGISTER", f"sip:{self.domain}", qop=qop)
                raw = self._register_msg(ue_c, ue_s, None, auth=auth, sec_verify=ss, expires=0)
                r = self.send_request(raw, (pcscf, pc_s), timeout=3, sock=sock)
            log(f"deregister: {r['start'] if r else 'no answer'}")
        except Exception as e:
            log("deregister failed:", repr(e))

    def ping_pcscf(self):
        """Send a protected SIP OPTIONS keepalive to the P-CSCF.

        Keeps the LTE RRC/MME session and P-CSCF IPsec state alive across long
        idle periods and detects silent bearer/MME detachment early.
        """
        if not self.registered or not self.pdn.addr or not self.pcscf or not self.sock_c:
            return False
        ha = fmt_host(self.pdn.addr)
        from_uri = self._from_uri()
        req_uri = f"sip:{self.domain}"
        for attempt in range(2):
            if not self.registered or not self.pdn.addr:
                return False
            lines = [
                f"OPTIONS {req_uri} SIP/2.0",
                f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={branch()};rport",
                "Max-Forwards: 70",
            ]
            lines += [f"Route: {r}" for r in self.service_route]
            lines += [
                f"From: <{from_uri}>;tag={tag()}",
                f"To: <{req_uri}>",
                f"Call-ID: {'%016x' % random.getrandbits(64)}@advanx1",
                "CSeq: 1 OPTIONS",
                f"P-Preferred-Identity: <{from_uri}>",
                "Accept: application/sdp",
                "Content-Length: 0", "", "",
            ]
            raw = "\r\n".join(lines).encode()
            try:
                r = self.send_request(raw, (self.pcscf, self.pc_s), timeout=8)
            except OSError as e:
                log(f"keepalive OPTIONS send error: {e!r}")
                r = None
            if r is not None:
                if r["code"] in (401, 407):
                    log(f"keepalive OPTIONS got {r['start']}; re-registering")
                    return False
                log(f"keepalive OPTIONS -> {r['start']}")
                return True
            if attempt == 0:
                if self.wake.wait(2):
                    return self.registered
        log("keepalive OPTIONS timed out (2/2); forcing IMS re-registration")
        return False

    def _pani_header(self):
        cid = self.m.cell_id_3gpp()
        if cid:
            return f"P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={self.imsi[:5]}{cid}"
        return None

    def _register_msg(self, pc, ps, sec_client, auth, sec_verify=None, expires=600000):
        self.cseq += 1
        ha = fmt_host(self.pdn.addr)
        lines = [
            f"REGISTER sip:{self.domain} SIP/2.0",
            f"Via: SIP/2.0/UDP {ha}:{pc};branch={branch()};rport",
            "Max-Forwards: 70",
            f"From: <{self.impu}>;tag={tag()}",
            f"To: <{self.impu}>",
            f"Call-ID: {self.callid}",
            f"CSeq: {self.cseq} REGISTER",
            f'Contact: <sip:{self.imsi}@{ha}:{ps}>;+sip.instance="<{self.instance}>";'
            f'+g.3gpp.smsip;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";'
            f'audio;+g.3gpp.mid-call;+g.3gpp.srvcc-alerting'
            + (";expires=0" if expires == 0 else ""),
            f"Expires: {expires}",
            "Supported: path,gruu,sec-agree",
        ]
        if sec_client or sec_verify:
            lines += ["Require: sec-agree", "Proxy-Require: sec-agree"]
        if sec_client:
            lines.append(f"Security-Client: {sec_client}")
        if sec_verify:
            lines.append(f"Security-Verify: {sec_verify}")
        pani = self._pani_header()
        if pani:
            lines.append(pani)
        if auth:
            lines.append(f"Authorization: {auth}")
        else:
            lines.append(
                f'Authorization: Digest username="{self.impi}",realm="{self.domain}",'
                f'uri="sip:{self.domain}",nonce="",response=""'
            )
        lines += [
            "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,MESSAGE,OPTIONS,NOTIFY",
            "User-Agent: AdvanX1-Linux-IMS/0.2",
            "Content-Length: 0", "", "",
        ]
        return "\r\n".join(lines)

    # -------- VoLTE RTP engine management
    def _stop_rtp(self, call):
        if not call:
            return
        proc = call.rtp_proc
        call.rtp_proc = None
        call.rtp_spec = None
        if proc:
            try:
                if proc.stdin:
                    proc.stdin.write(b"QUIT\n")
                    proc.stdin.flush()
            except OSError:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _set_rtp_mute(self, call, muted):
        if call and call.rtp_proc and call.rtp_proc.poll() is None and call.rtp_proc.stdin:
            try:
                call.rtp_proc.stdin.write(b"MUTE 1\n" if muted else b"MUTE 0\n")
                call.rtp_proc.stdin.flush()
            except OSError:
                pass

    def _start_rtp(self, call, remote_sdp):
        if not remote_sdp:
            return
        held = (
            remote_sdp.get("port", 0) <= 0
            or remote_sdp.get("ip") in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0")
            or remote_sdp.get("direction") in ("sendonly", "inactive")
        )
        if remote_sdp.get("port", 0) <= 0 or remote_sdp.get("ip") in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
            self._set_rtp_mute(call, True)
            return
        spec = (remote_sdp["ip"], remote_sdp["port"], remote_sdp["codec"], remote_sdp["dtmf_pt"])
        if call.rtp_proc and call.rtp_proc.poll() is None:
            if call.rtp_spec == spec:
                self._set_rtp_mute(call, held)
                return
            log(f"RTP peer/codec changed -> restarting RTP ({remote_sdp['codec'][0]} {remote_sdp['ip']}:{remote_sdp['port']})")
            self._stop_rtp(call)
        cname, pt, _rate, oa = remote_sdp["codec"]
        u = desktop_user()
        uid = u.pw_uid if u else 1000
        cmd = [
            RTP_BIN,
            "--local-ip", self.pdn.addr,
            "--local-port", str(call.local_rtp_port),
            "--remote-ip", remote_sdp["ip"],
            "--remote-port", str(remote_sdp["port"]),
            "--codec", cname,
            "--pt", str(pt),
            "--octet-align", str(oa),
            "--dtmf-pt", str(remote_sdp["dtmf_pt"]),
            "--ifname", self.pdn.ifname,
            "--uid", str(uid),
        ]
        log(f"starting RTP {cname} pt={pt} oa={oa} {self.pdn.addr}:{call.local_rtp_port} <-> {remote_sdp['ip']}:{remote_sdp['port']}")
        call.rtp_proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        call.rtp_spec = spec
        if held:
            self._set_rtp_mute(call, True)

    def _set_call_flag(self, active):
        try:
            if active:
                with open(CALL_FLAG, "w"):
                    pass
            elif os.path.exists(CALL_FLAG):
                os.unlink(CALL_FLAG)
        except OSError:
            pass

    def _notify_call_state(self, call, state):
        if not call:
            return
        num = (call.display_number or "-").replace(" ", "")
        try:
            self.m.send_line(f"CALL {call.direction} {state} {num}")
        except OSError:
            pass

    def _teardown_call(self, notify=True):
        with self.call_lock:
            call = self.call
            self.call = None
        self._set_call_flag(False)
        if call:
            call.ack_ev.set()
            self._stop_rtp(call)
        if call and notify:
            self._notify_call_state(call, "terminated")

    # -------- VoLTE SIP call control
    def _from_uri(self):
        return next((u for u in self.assoc if u.startswith("sip:")), self.impu)

    def _send_prack(self, call, prov_resp):
        rseq = h(prov_resp, "rseq")
        cseq_h = h(prov_resp, "cseq")
        if not rseq or not cseq_h:
            return
        ha = fmt_host(self.pdn.addr)
        call.cseq += 1
        to_h = h(prov_resp, "to") or f"<{call.remote_uri}>"
        from_h = h(prov_resp, "from") or f"<{self._from_uri()}>;tag={call.local_tag}"
        contact_h = h(prov_resp, "contact")
        req_uri = re.search(r"<([^>]+)>", contact_h).group(1) if (contact_h and "<" in contact_h) else call.remote_uri
        lines = [
            f"PRACK {req_uri} SIP/2.0",
            f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={branch()};rport",
            "Max-Forwards: 70",
        ]
        lines += [f"Route: {r}" for r in (call.route_set or self.service_route)]
        lines += [
            f"From: {from_h}",
            f"To: {to_h}",
            f"Call-ID: {call.call_id}",
            f"CSeq: {call.cseq} PRACK",
            f"RAck: {rseq.strip()} {cseq_h.strip()}",
            f"P-Preferred-Identity: <{self._from_uri()}>",
            "Content-Length: 0", "", "",
        ]
        self.sock_c.sendto("\r\n".join(lines).encode(), (self.pcscf, self.pc_s))

    def _send_ack(self, call, resp):
        ha = fmt_host(self.pdn.addr)
        cseq_num = (h(resp, "cseq") or "1 INVITE").split()[0]
        to_h = h(resp, "to") or f"<{call.remote_uri}>"
        from_h = h(resp, "from") or f"<{self._from_uri()}>;tag={call.local_tag}"
        contact_h = h(resp, "contact")
        req_uri = re.search(r"<([^>]+)>", contact_h).group(1) if (contact_h and "<" in contact_h) else call.remote_uri
        call.remote_contact = req_uri
        lines = [
            f"ACK {req_uri} SIP/2.0",
            f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={branch()};rport",
            "Max-Forwards: 70",
        ]
        lines += [f"Route: {r}" for r in (call.route_set or self.service_route)]
        lines += [
            f"From: {from_h}",
            f"To: {to_h}",
            f"Call-ID: {call.call_id}",
            f"CSeq: {cseq_num} ACK",
            "Content-Length: 0", "", "",
        ]
        self.sock_c.sendto("\r\n".join(lines).encode(), (self.pcscf, self.pc_s))

    def dial(self, number):
        if not self.registered:
            raise RuntimeError("IMS not registered")
        with self.call_lock:
            if self.call is not None:
                raise RuntimeError("call already in progress")
            target = f"tel:{number}" if number.startswith("+") else f"sip:{number}@{self.domain};user=phone"
            call = CallSession("%016x@advanx1" % random.getrandbits(64), target, "mo", display_number=number)
            self.call = call
            self._set_call_flag(True)

        ha = fmt_host(self.pdn.addr)
        from_uri = self._from_uri()
        sdp = build_sdp(self.pdn.addr, call.local_rtp_port,
                        sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver)
        call.invite_branch = branch()
        lines = [
            f"INVITE {target} SIP/2.0",
            f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={call.invite_branch};rport",
            "Max-Forwards: 70",
        ]
        lines += [f"Route: {r}" for r in self.service_route]
        lines += [
            f"From: <{from_uri}>;tag={call.local_tag}",
            f"To: <{target}>",
            f"Call-ID: {call.call_id}",
            f"CSeq: {call.cseq} INVITE",
            f'Contact: <sip:{self.imsi}@{ha}:{self.ue_s}>;+sip.instance="<{self.instance}>";'
            f'+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio',
            f"P-Preferred-Identity: <{from_uri}>",
            'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"',
            "Supported: 100rel,timer",
            "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,OPTIONS",
            "Content-Type: application/sdp",
            f"Content-Length: {len(sdp)}",
        ]
        pani = self._pani_header()
        if pani:
            lines.insert(-2, pani)
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + sdp

        def run_mo():
            def on_prov(resp):
                log(f"MO call provisional: {resp['start']}")
                rr = hall(resp, "record-route")
                if rr:
                    call.route_set = list(reversed(rr))
                to_h = h(resp, "to") or ""
                m = re.search(r"tag=([^;\s]+)", to_h)
                if m:
                    call.remote_tag = m.group(1)
                if resp["code"] in (180, 183):
                    if call.state != "ringing":
                        call.state = "ringing"
                        self._notify_call_state(call, "ringing-out")
                if "100rel" in (h(resp, "require") or "").lower():
                    self._send_prack(call, resp)
                if resp["body"]:
                    rsdp = parse_remote_sdp(resp["body"])
                    if rsdp:
                        call.remote_sdp = rsdp
                        self._start_rtp(call, rsdp)

            resp = self.send_request(raw, (self.pcscf, self.pc_s), timeout=60, on_provisional=on_prov)
            if not resp or resp["code"] != 200:
                log(f"MO call failed: {resp['start'] if resp else 'timeout'}")
                self._teardown_call()
                return
            rr = hall(resp, "record-route")
            if rr:
                call.route_set = list(reversed(rr))
            to_h = h(resp, "to") or ""
            m = re.search(r"tag=([^;\s]+)", to_h)
            if m:
                call.remote_tag = m.group(1)
            self._send_ack(call, resp)
            call.state = "active"
            self._notify_call_state(call, "active")
            rsdp = parse_remote_sdp(resp["body"]) if resp["body"] else call.remote_sdp
            if rsdp:
                call.remote_sdp = rsdp
                self._start_rtp(call, rsdp)
            log(f"MO VoLTE call active with {mask_num(number)}")

        threading.Thread(target=run_mo, daemon=True).start()
        return {"call_id": call.call_id, "state": call.state}

    def _contact_header(self):
        ha = fmt_host(self.pdn.addr)
        return (
            f'Contact: <sip:{self.imsi}@{ha}:{self.ue_s}>;+sip.instance="<{self.instance}>";'
            f'+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio'
        )

    @staticmethod
    def _session_timer_headers(req):
        se = h(req, "session-expires") if req else None
        if not se:
            return []
        m = re.match(r"\s*(\d+)", se)
        secs = int(m.group(1)) if m else 1800
        rm = re.search(r"refresher=(uac|uas)", se.lower())
        refresher = rm.group(1) if rm else "uac"
        return [
            "Supported: timer",
            "Require: timer",
            f"Session-Expires: {secs};refresher={refresher}",
        ]

    @staticmethod
    def _sdp_answer_direction(remote_dir):
        return {
            "sendonly": "recvonly",
            "recvonly": "sendonly",
            "inactive": "inactive",
        }.get(remote_dir, "sendrecv")

    @staticmethod
    def _offer_codecs_for_call(call):
        codecs = []
        dtmf_pt = 101
        if call and call.remote_sdp:
            codecs.append(call.remote_sdp["codec"])
            dtmf_pt = call.remote_sdp["dtmf_pt"]
        codecs.extend(supported_codecs())
        return codecs, dtmf_pt

    def _send_200_reliable(self, call, req, send, extra, sdp):
        call.ack_ev.clear()
        self.reply(req, send, 200, "OK", extra=extra, body=sdp, to_tag=call.local_tag)
        via0 = (h(req, "via") or "").upper()
        if "SIP/2.0/TCP" in via0:
            return

        def retransmit():
            for delay in (0.5, 1.0, 2.0, 4.0):
                if call.ack_ev.wait(delay):
                    return
                with self.call_lock:
                    if self.call is not call or call.state != "active":
                        return
                try:
                    self.reply(req, send, 200, "OK", extra=extra, body=sdp, to_tag=call.local_tag)
                except Exception:
                    return

        threading.Thread(target=retransmit, daemon=True).start()

    def answer_call(self):
        with self.call_lock:
            call = self.call
        if not call or call.direction != "mt" or call.state != "ringing":
            raise RuntimeError("no incoming ringing call")
        if call.remote_sdp:
            ans_dir = self._sdp_answer_direction(call.remote_sdp.get("direction", "sendrecv"))
            sdp = build_sdp(
                self.pdn.addr, call.local_rtp_port,
                codecs=[call.remote_sdp["codec"]],
                dtmf_pt=call.remote_sdp["dtmf_pt"],
                sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
                direction=ans_dir,
                precond=call.remote_sdp.get("precond", False),
            )
        else:
            codecs, dtmf_pt = self._offer_codecs_for_call(call)
            sdp = build_sdp(
                self.pdn.addr, call.local_rtp_port,
                codecs=codecs, dtmf_pt=dtmf_pt,
                sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
            )
        extra = [
            self._contact_header(),
            "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,OPTIONS",
        ] + self._session_timer_headers(call.invite_req)
        pani = self._pani_header()
        if pani:
            extra.append(pani)
        extra.append("Content-Type: application/sdp")
        call.state = "active"
        self._send_200_reliable(call, call.invite_req, call.invite_send, extra, sdp)
        if call.remote_sdp:
            self._start_rtp(call, call.remote_sdp)
        self._notify_call_state(call, "active")
        log("MT VoLTE call answered")
        return {"call_id": call.call_id, "state": "active"}

    def hangup_call(self):
        with self.call_lock:
            call = self.call
        if not call:
            return {"state": "idle"}
        ha = fmt_host(self.pdn.addr)
        try:
            if call.direction == "mt" and call.state == "ringing" and call.invite_req:
                self.reply(call.invite_req, call.invite_send, 603, "Decline", to_tag=call.local_tag)
            elif call.direction == "mo" and call.state in ("dialing", "ringing"):
                lines = [
                    f"CANCEL {call.remote_uri} SIP/2.0",
                    f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={call.invite_branch};rport",
                    "Max-Forwards: 70",
                ]
                lines += [f"Route: {r}" for r in self.service_route]
                lines += [
                    f"From: <{self._from_uri()}>;tag={call.local_tag}",
                    f"To: <{call.remote_uri}>",
                    f"Call-ID: {call.call_id}",
                    f"CSeq: 1 CANCEL",
                    "Content-Length: 0", "", "",
                ]
                self.sock_c.sendto("\r\n".join(lines).encode(), (self.pcscf, self.pc_s))
            else:
                call.cseq += 1
                if call.direction == "mt" and call.invite_from and call.invite_to:
                    from_h = call.invite_to if "tag=" in call.invite_to else f"{call.invite_to};tag={call.local_tag}"
                    to_h = call.invite_from
                else:
                    from_h = f"<{self._from_uri()}>;tag={call.local_tag}"
                    to_h = f"<{call.remote_uri}>" + (f";tag={call.remote_tag}" if call.remote_tag else "")
                lines = [
                    f"BYE {call.remote_contact} SIP/2.0",
                    f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={branch()};rport",
                    "Max-Forwards: 70",
                ]
                lines += [f"Route: {r}" for r in (call.route_set or self.service_route)]
                lines += [
                    f"From: {from_h}",
                    f"To: {to_h}",
                    f"Call-ID: {call.call_id}",
                    f"CSeq: {call.cseq} BYE",
                    "Content-Length: 0", "", "",
                ]
                self.sock_c.sendto("\r\n".join(lines).encode(), (self.pcscf, self.pc_s))
        finally:
            self._teardown_call()
        log("VoLTE call hung up")
        return {"state": "idle"}

    def send_dtmf(self, digit):
        with self.call_lock:
            call = self.call
        if not call or not call.rtp_proc or not call.rtp_proc.stdin:
            raise RuntimeError("no active VoLTE call")
        call.rtp_proc.stdin.write(f"DTMF {digit[0]}\n".encode())
        call.rtp_proc.stdin.flush()
        return {"ok": True}

    # -------- incoming requests
    def reply(self, req, send, code, reason, extra=(), body=b"", to_tag=None):
        names = {
            "via": "Via",
            "record-route": "Record-Route",
            "from": "From",
            "to": "To",
            "call-id": "Call-ID",
            "cseq": "CSeq",
        }
        keys = ("via", "from", "to", "call-id", "cseq")
        if req.get("method") == "INVITE" and code in (180, 183, 200):
            keys = ("via", "record-route", "from", "to", "call-id", "cseq")
        lines = [f"SIP/2.0 {code} {reason}"]
        for k in keys:
            for v in hall(req, k):
                if k == "to" and code > 100 and "tag=" not in v:
                    v += f";tag={to_tag or tag()}"
                lines.append(f"{names[k]}: {v}")
        lines += list(extra) + [f"Content-Length: {len(body)}", "", ""]
        raw = "\r\n".join(lines).encode() + body
        try:
            send(raw)
        except OSError:
            if self.sock_s and self.pcscf:
                self.sock_s.sendto(raw, (self.pcscf, self.pc_s))

    def _handle_reinvite(self, call, req, send):
        self.reply(req, send, 100, "Trying")
        ch = h(req, "contact")
        if ch and "<" in ch:
            call.remote_contact = re.search(r"<([^>]+)>", ch).group(1)
        if req["body"]:
            rsdp = parse_remote_sdp(req["body"], allow_zero_port=True)
            if not rsdp:
                log("in-dialog re-INVITE rejected: 488 Not Acceptable Here")
                self.reply(req, send, 488, "Not Acceptable Here", to_tag=call.local_tag)
                return
            call.remote_sdp = rsdp
            call.sdp_ver += 1
            ans_dir = self._sdp_answer_direction(rsdp["direction"])
            sdp = build_sdp(
                self.pdn.addr, call.local_rtp_port,
                codecs=[rsdp["codec"]],
                dtmf_pt=rsdp["dtmf_pt"],
                sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
                direction=ans_dir,
                precond=rsdp["precond"],
            )
            if call.state == "active":
                self._start_rtp(call, rsdp)
            kind = f"with SDP {rsdp['codec'][0]} {rsdp['ip']}:{rsdp['port']} ({rsdp['direction']})"
        else:
            call.sdp_ver += 1
            codecs, dtmf_pt = self._offer_codecs_for_call(call)
            sdp = build_sdp(
                self.pdn.addr, call.local_rtp_port,
                codecs=codecs, dtmf_pt=dtmf_pt,
                sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
            )
            kind = "delayed offer (no SDP)"
        extra = [
            self._contact_header(),
            "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,OPTIONS",
        ] + self._session_timer_headers(req)
        pani = self._pani_header()
        if pani:
            extra.append(pani)
        extra.append("Content-Type: application/sdp")
        log(f"in-dialog re-INVITE {kind} -> 200 OK")
        self._send_200_reliable(call, req, send, extra, sdp)

    def on_request(self, req, send):
        meth = req["method"]
        key = (h(req, "call-id"), h(req, "cseq"))
        dup = key in self.seen
        now = time.time()
        self.seen = {k: t for k, t in self.seen.items() if now - t < 300}
        self.seen[key] = now
        log(f"<- {meth}{' (dup)' if dup else ''} {len(req['body'])} B")

        if meth == "MESSAGE":
            self.reply(req, send, 200, "OK")
            if dup:
                return
            ctype = (h(req, "content-type") or "").lower()
            if "vnd.3gpp.sms" in ctype:
                body = req["body"]
                if body and body[0] & 0x07 in (smspdu.RP_ACK_N_MS, smspdu.RP_ERROR_N_MS):
                    self.on_sms_rp(req)
                else:
                    self.work.put((self.on_sms_rp, (req,)))
        elif meth == "INVITE":
            if dup:
                return
            cid = h(req, "call-id")
            with self.call_lock:
                existing = self.call
            if existing is not None:
                if existing.call_id != cid:
                    self.reply(req, send, 100, "Trying")
                    self.reply(req, send, 486, "Busy Here")
                    return
                self._handle_reinvite(existing, req, send)
                return
            self.reply(req, send, 100, "Trying")
            rsdp = parse_remote_sdp(req["body"]) if req["body"] else None
            if req["body"] and not rsdp:
                log("incoming INVITE rejected: 488 Not Acceptable Here")
                self.reply(req, send, 488, "Not Acceptable Here")
                return
            pai = h(req, "p-asserted-identity") or h(req, "from") or "unknown"
            m = re.search(r"<([^>]+)>", pai)
            caller = m.group(1) if m else pai
            call = CallSession(cid, caller, "mt")
            call.invite_req = req
            call.invite_send = send
            call.invite_from = h(req, "from")
            call.invite_to = h(req, "to")
            call.remote_sdp = rsdp
            from_h = call.invite_from or ""
            tm = re.search(r"tag=([^;\s]+)", from_h)
            if tm:
                call.remote_tag = tm.group(1)
            ch = h(req, "contact")
            if ch and "<" in ch:
                call.remote_contact = re.search(r"<([^>]+)>", ch).group(1)
            rr = hall(req, "record-route")
            if rr:
                call.route_set = rr
            with self.call_lock:
                self.call = call
            self._set_call_flag(True)
            req_require = (h(req, "require") or "").lower()
            pani = self._pani_header()
            base_extra = [
                self._contact_header(),
                "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,OPTIONS",
            ]
            if pani:
                base_extra.append(pani)
            if rsdp and ("precondition" in req_require or ("100rel" in req_require and rsdp.get("precond"))):
                call.rseq += 1
                ans_dir = self._sdp_answer_direction(rsdp["direction"])
                sdp_183 = build_sdp(
                    self.pdn.addr, call.local_rtp_port,
                    codecs=[rsdp["codec"]], dtmf_pt=rsdp["dtmf_pt"],
                    sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
                    direction=ans_dir, precond=rsdp["precond"],
                )
                req_tags = ["100rel"] + (["precondition"] if "precondition" in req_require else [])
                extra_183 = base_extra + [
                    f"Require: {', '.join(req_tags)}",
                    f"RSeq: {call.rseq}",
                    "Content-Type: application/sdp",
                ]
                self.reply(req, send, 183, "Session Progress", extra=extra_183,
                           body=sdp_183, to_tag=call.local_tag)
            extra_180 = list(base_extra)
            if "100rel" in req_require:
                call.rseq += 1
                extra_180 += ["Require: 100rel", f"RSeq: {call.rseq}"]
            self.reply(req, send, 180, "Ringing", extra=extra_180, to_tag=call.local_tag)
            log(f"incoming VoLTE call from {mask_num(caller)}")
            self._notify_call_state(call, "ringing-in")
            notify_desktop("Incoming VoLTE Call", f"From {call.display_number}")
        elif meth == "ACK":
            cid = h(req, "call-id")
            with self.call_lock:
                call = self.call if (self.call and self.call.call_id == cid) else None
            if call:
                call.ack_ev.set()
                if req["body"]:
                    rsdp = parse_remote_sdp(req["body"], allow_zero_port=True)
                    if rsdp:
                        log(f"ACK SDP: {rsdp['codec'][0]} pt={rsdp['codec'][1]} oa={rsdp['codec'][3]} {rsdp['ip']}:{rsdp['port']} ({rsdp['direction']})")
                        call.remote_sdp = rsdp
                        if call.state == "active":
                            self._start_rtp(call, rsdp)
        elif meth == "BYE":
            cid = h(req, "call-id")
            with self.call_lock:
                call = self.call if (self.call and self.call.call_id == cid) else None
            self.reply(req, send, 200, "OK", to_tag=call.local_tag if call else None)
            if call:
                log("remote party hung up (BYE)")
                self._teardown_call()
        elif meth == "CANCEL":
            cid = h(req, "call-id")
            with self.call_lock:
                call = self.call if (self.call and self.call.call_id == cid) else None
            self.reply(req, send, 200, "OK", to_tag=call.local_tag if call else None)
            if call:
                if call.invite_req:
                    self.reply(call.invite_req, call.invite_send, 487,
                               "Request Terminated", to_tag=call.local_tag)
                self._teardown_call()
        elif meth == "UPDATE":
            cid = h(req, "call-id")
            with self.call_lock:
                call = self.call if (self.call and self.call.call_id == cid) else None
            if call:
                extra = [self._contact_header()] + self._session_timer_headers(req)
                if req["body"]:
                    rsdp = parse_remote_sdp(req["body"], allow_zero_port=True)
                    if not rsdp:
                        self.reply(req, send, 488, "Not Acceptable Here", to_tag=call.local_tag)
                        return
                    call.remote_sdp = rsdp
                    call.sdp_ver += 1
                    ans_dir = self._sdp_answer_direction(rsdp["direction"])
                    sdp = build_sdp(
                        self.pdn.addr, call.local_rtp_port,
                        codecs=[rsdp["codec"]], dtmf_pt=rsdp["dtmf_pt"],
                        sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
                        direction=ans_dir, precond=rsdp["precond"],
                    )
                    if call.state == "active":
                        self._start_rtp(call, rsdp)
                    self.reply(req, send, 200, "OK", extra=extra + ["Content-Type: application/sdp"],
                               body=sdp, to_tag=call.local_tag)
                else:
                    self.reply(req, send, 200, "OK", extra=extra, to_tag=call.local_tag)
            else:
                self.reply(req, send, 200, "OK")
        elif meth == "PRACK":
            cid = h(req, "call-id")
            with self.call_lock:
                call = self.call if (self.call and self.call.call_id == cid) else None
            if call and req["body"]:
                rsdp = parse_remote_sdp(req["body"], allow_zero_port=True)
                if rsdp:
                    call.remote_sdp = rsdp
                    call.sdp_ver += 1
                    ans_dir = self._sdp_answer_direction(rsdp["direction"])
                    sdp = build_sdp(
                        self.pdn.addr, call.local_rtp_port,
                        codecs=[rsdp["codec"]], dtmf_pt=rsdp["dtmf_pt"],
                        sess_id=call.sdp_sess_id, sess_ver=call.sdp_ver,
                        direction=ans_dir, precond=rsdp["precond"],
                    )
                    self.reply(req, send, 200, "OK", extra=[self._contact_header(), "Content-Type: application/sdp"],
                               body=sdp, to_tag=call.local_tag)
                    return
            self.reply(req, send, 200, "OK", to_tag=call.local_tag if call else None)
        elif meth in ("OPTIONS", "NOTIFY"):
            self.reply(req, send, 200, "OK")
        else:
            self.reply(req, send, 405, "Method Not Allowed")

    # -------- SMS over IMS
    def on_sms_rp(self, req):
        rp = smspdu.decode_rp(req["body"])
        if rp["type"] == smspdu.RP_DATA_N_MS:
            handed = self.hand_to_mm(rp["oa"], rp["tpdu"])
            if not handed:
                self.deliver(smspdu.decode_deliver(rp["tpdu"]))
            self._send_rp(
                smspdu.rp_ack_ms_n(rp["mr"]),
                in_reply_to=h(req, "call-id"),
                to=re.search(r"<([^>]+)>", h(req, "from")).group(1),
                wait=False,
            )
        elif rp["type"] in (smspdu.RP_ACK_N_MS, smspdu.RP_ERROR_N_MS):
            ok = rp["type"] == smspdu.RP_ACK_N_MS
            w = self.mo_wait.get(rp["mr"])
            if w:
                w[1] = (ok, rp.get("cause"))
                w[0].set()

    def hand_to_mm(self, smsc, tpdu):
        while not self.m.mtres.empty():
            self.m.mtres.get_nowait()
        self.m.send_line(f"MT {smsc or '-'} {tpdu.hex()}")
        try:
            res = self.m.mtres.get(timeout=10)
        except queue.Empty:
            res = "ERR timeout"
        return res.startswith("OK")

    def deliver(self, d):
        if d["concat"]:
            ref, total, seq = d["concat"]
            key = (d["from"], ref)
            now = time.time()
            self.concat = {k: v for k, v in self.concat.items() if now - v["t"] < 86400}
            ent = self.concat.setdefault(key, {"t": now, "parts": {}})
            ent["parts"][seq] = d["text"]
            if len(ent["parts"]) < total:
                return
            d = dict(d, text="".join(ent["parts"][i] for i in sorted(ent["parts"])))
            del self.concat[key]
        rec = {"from": d["from"], "time": d["time"], "text": d["text"], "received": time.time()}
        path = os.path.join(STATE_DIR, "sms.jsonl")
        try:
            if os.path.getsize(path) > SMS_LOG_MAX:
                os.replace(path, path + ".1")
        except OSError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        notify_desktop(f"SMS from {d['from']}", d["text"])

    def _send_rp(self, body, to, in_reply_to=None, wait=True):
        with self.mr_lock:
            self.cseq += 1
        ha = fmt_host(self.pdn.addr)
        from_uri = self._from_uri()
        lines = [
            f"MESSAGE {to} SIP/2.0",
            f"Via: SIP/2.0/UDP {ha}:{self.ue_c};branch={branch()};rport",
            "Max-Forwards: 70",
        ]
        lines += [f"Route: {r}" for r in self.service_route]
        lines += [
            f"From: <{from_uri}>;tag={tag()}",
            f"To: <{to}>",
            f"Call-ID: {'%016x' % random.getrandbits(64)}@advanx1",
            f"CSeq: {self.cseq} MESSAGE",
            f"P-Preferred-Identity: <{from_uri}>",
            "Content-Type: application/vnd.3gpp.sms",
            "Request-Disposition: no-fork",
            "Accept-Contact: *;+g.3gpp.smsip",
            "Allow: MESSAGE",
        ]
        if in_reply_to:
            lines.append(f"In-Reply-To: {in_reply_to}")
        pani = self._pani_header()
        if pani:
            lines.append(pani)
        lines += [f"Content-Length: {len(body)}", "", ""]
        raw = "\r\n".join(lines).encode() + body
        if not wait:
            self.sock_c.sendto(raw, (self.pcscf, self.pc_s))
            return None
        return self.send_request(raw, (self.pcscf, self.pc_s), timeout=15)

    def _normalize_cn_shortcode_tpdu(self, tpdu):
        """Rewrite international +86 TP-DA (0x91) to national (0x81) for CN domestic
        short codes (10086, 10010, 95588, 106...) which CN SMSCs reject with RP cause 127."""
        if not self.imsi.startswith("460") or len(tpdu) < 5 or (tpdu[0] & 0x03) != 0x01:
            return tpdu
        ndig, toa = tpdu[2], tpdu[3]
        nbytes = (ndig + 1) // 2
        if toa != 0x91 or len(tpdu) < 4 + nbytes:
            return tpdu
        digits = smspdu.bcd_digits(tpdu[4:4 + nbytes])[:ndig]
        if not digits.startswith("86") or len(digits) < 5:
            return tpdu
        local = digits[2:]
        if not local.isdigit():
            return tpdu
        if len(local) == 11 and local[0] == "1" and "3" <= local[1] <= "9":
            return tpdu
        if local[0] == "0":
            return tpdu
        log(f"normalizing CN short code TP-DA +{digits} -> {local}")
        return tpdu[:2] + smspdu.encode_tp_address(local) + tpdu[4 + nbytes:]

    def send_tpdu(self, tpdu):
        if not self.registered:
            return False, "not registered"
        tpdu = self._normalize_cn_shortcode_tpdu(tpdu)
        if not self.smsc:
            self.smsc = self.m.smsc()
        if not self.smsc:
            return False, "SMSC (+CSCA?) unavailable"
        with self.mr_lock:
            self.mr = (self.mr + 1) & 0xFF
            mr = self.mr
        w = [threading.Event(), None]
        self.mo_wait[mr] = w
        try:
            sc = f"sip:{self.smsc}@{self.domain};user=phone"
            r = self._send_rp(smspdu.rp_data_ms_n(mr, self.smsc, tpdu), to=sc)
            if not r or r["code"] >= 300:
                return False, r["start"] if r else "no SIP answer"
            if not w[0].wait(30):
                return False, "no RP-ACK from SMSC"
            ok, cause = w[1]
            return ok, "" if ok else f"RP cause {cause}"
        finally:
            self.mo_wait.pop(mr, None)

    def on_bridge_call(self, kind, rid, arg):
        try:
            if kind == "DIAL":
                self.dial(arg)
            elif kind == "ANSWER":
                self.answer_call()
            elif kind == "HANGUP":
                self.hangup_call()
            elif kind == "DTMF":
                self.send_dtmf(arg)
            else:
                raise RuntimeError(f"unknown call op {kind}")
            self.m.send_line(f"CALLRES {rid} OK")
        except Exception as e:
            msg = str(e).replace("\r", " ").replace("\n", " ") or repr(e)
            log(f"bridge {kind} failed: {msg}")
            try:
                self.m.send_line(f"CALLRES {rid} ERR {msg}")
            except OSError:
                pass

    def on_mo(self, rid, tpdu):
        def job():
            try:
                ok, why = self.send_tpdu(tpdu)
            except Exception as e:
                ok, why = False, repr(e)
            self.m.send_line(f"MORES {rid} OK" if ok else f"MORES {rid} ERR {why}")
        threading.Thread(target=job, daemon=True).start()

    def send_sms(self, number, text):
        if not self.registered:
            raise RuntimeError("not registered")
        results = []
        for tpdu in smspdu.encode_submit(number, text):
            ok, why = self.send_tpdu(tpdu)
            results.append("RP-ACK" if ok else why)
        return results

    # -------- control socket
    def ctl_loop(self):
        if os.path.exists(CTL):
            os.unlink(CTL)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(CTL)
        os.chmod(CTL, 0o600)
        if CTL_COMPAT:
            try:
                if os.path.lexists(CTL_COMPAT):
                    os.unlink(CTL_COMPAT)
                os.symlink(CTL, CTL_COMPAT)
            except OSError:
                pass
        srv.listen(4)
        while True:
            c, _ = srv.accept()
            try:
                req = json.loads(c.recv(65536).decode())
                cmd = req.get("cmd")
                if cmd == "send":
                    out = {"ok": True, "result": self.send_sms(req["to"], req["text"])}
                elif cmd == "dial":
                    out = {"ok": True, **self.dial(req["to"])}
                elif cmd == "answer":
                    out = {"ok": True, **self.answer_call()}
                elif cmd == "hangup":
                    out = {"ok": True, **self.hangup_call()}
                elif cmd == "dtmf":
                    out = self.send_dtmf(req["digit"])
                else:
                    call_info = None
                    with self.call_lock:
                        if self.call:
                            call_info = {
                                "call_id": self.call.call_id,
                                "direction": self.call.direction,
                                "state": self.call.state,
                                "remote": self.call.remote_uri,
                            }
                    out = {
                        "ok": True,
                        "slot": SLOT,
                        "registered": self.registered,
                        "pdn": self.pdn.ifname,
                        "addr": self.pdn.addr,
                        "pcscf": self.pdn.pcscf,
                        "smsc": self.smsc,
                        "expires": self.expires,
                        "codecs": [c[0] for c in supported_codecs()],
                        "call": call_info,
                    }
            except Exception as e:
                out = {"ok": False, "error": repr(e)}
            c.sendall(json.dumps(out).encode())
            c.close()

    def _mask(self, xs):
        return [mask_num(x.replace(self.imsi, self.imsi[:5] + "********" + self.imsi[-2:])) for x in xs]

    def run(self):
        def stop(signum, _frame):
            log(f"signal {signum}: shutting down")
            self._teardown_call()
            self.deregister()
            self.ipsec.flush_all()
            os._exit(0)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        threading.Thread(target=self.ctl_loop, daemon=True).start()
        threading.Thread(target=self.rx_loop, daemon=True).start()
        threading.Thread(target=self.worker_loop, daemon=True).start()
        self._set_call_flag(False)
        self.m.mo_handler = self.on_mo
        self.m.call_handler = self.on_bridge_call
        self.m.on_disconnect = self.ipsec.flush_all
        self.pdn.on_lost = self.on_bearer_lost

        def on_net_urc(line):
            if not self.registered and (
                re.search(r'\+EIF:\s*\d+,\s*"?ifup"?', line)
                or re.search(r"\+(?:CGEV:\s*ME PDN ACT|CIREGU:|MTKREG:\s*1\b)", line)
            ):
                self.wake.set()

        self.m.urc_handlers.append(on_net_urc)
        self.m.send_line("REG 0")
        rereg = int(os.environ.get("MTK_IMSD_REREG", "0"))
        keepalive = int(os.environ.get("MTK_IMSD_KEEPALIVE", "180"))
        backoff = 10
        while True:
            try:
                self.register()
                # Clear wake events raised by +EIF/+CGEV URCs during register()
                self.wake.clear()
                if not self.smsc:
                    self.smsc = self.m.smsc()
                backoff = 10
                now = time.monotonic()
                reg_iv = rereg or min(600, max(60, self.expires // 2))
                deadline = now + reg_iv
                next_ka = (now + keepalive) if keepalive > 0 else float("inf")
                while True:
                    now = time.monotonic()
                    if now >= deadline:
                        break
                    wait_s = min(60.0, deadline - now, max(1.0, next_ka - now))
                    if self.wake.wait(max(0.5, wait_s)):
                        break
                    if self.pdn.addr and self.pdn.addr not in self.pdn.global_addrs():
                        log("IMS address changed; re-registering")
                        self.pdn.addr = None
                        break
                    now = time.monotonic()
                    if keepalive > 0 and now >= next_ka:
                        next_ka = now + keepalive
                        with self.call_lock:
                            in_call = self.call is not None
                        if not in_call and self.registered and not self.ping_pcscf():
                            self.registered = False
                            try:
                                self.m.send_line("REG 0")
                            except OSError:
                                pass
                            break
                # Avoid rotating IPsec SAs mid-call on routine timer refresh.
                while self.registered:
                    with self.call_lock:
                        in_call = self.call is not None
                    if not in_call:
                        break
                    self.wake.wait(5)
                self.wake.clear()
                log("re-registering")
            except Exception as e:
                self.registered = False
                try:
                    self.m.send_line("REG 0")
                except OSError:
                    pass
                # Disarm MOLY VDM VoLTE hijacking while unregistered so CS calls stay safe
                if not self.pdn.addr:
                    for disarm in ("AT+EIMSCFG=0,0,0,0,0,0", "AT+EIMS=0"):
                        try:
                            self.m.at(disarm, timeout=5)
                        except Exception:
                            pass
                log("registration failed:", repr(e), f"; retry in {backoff}s")
                # Discard wake events raised during the failed attempt
                # (e.g. +EIF/+CGEV/+CIREGU URCs, bearer-lost). Without
                # this, wake.wait() returns immediately and the retry
                # loop spins with no backoff, flooding the journal.
                # A URC arriving during the wait still wakes it early.
                self.wake.clear()
                woken = self.wake.wait(backoff)
                self.wake.clear()
                backoff = 10 if woken else min(backoff * 2, 30)


def pick_sec_offer(offers):
    good = []
    for o in offers:
        p = dict(re.findall(r"([a-z-]+)=([^;,\s]+)", o.lower()))
        if not o.lower().startswith("ipsec-3gpp"):
            continue
        if p.get("alg") not in ("hmac-sha-1-96", "hmac-md5-96"):
            continue
        if p.get("ealg", "null") not in ("null", "aes-cbc", "des-ede3-cbc"):
            continue
        if not all(k in p for k in ("spi-c", "spi-s", "port-c", "port-s")):
            continue
        good.append((float(p.get("q", "0.1")), p))
    if not good:
        raise RuntimeError(f"no usable Security-Server offer in {offers}")
    return max(good, key=lambda x: x[0])[1]


def build_digest_auth(username, realm, nonce, res, method, uri, qop=None, auts=None):
    ha1 = hashlib.md5(f"{username}:{realm}:".encode() + res).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    if qop == "auth":
        cnonce = "%08x" % random.getrandbits(32)
        nc = "00000001"
        resp = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
        s = (
            f'Digest username="{username}",realm="{realm}",nonce="{nonce}",'
            f'uri="{uri}",qop=auth,nc={nc},cnonce="{cnonce}",'
            f'response="{resp}",algorithm=AKAv1-MD5'
        )
    else:
        resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
        s = (
            f'Digest username="{username}",realm="{realm}",nonce="{nonce}",'
            f'uri="{uri}",response="{resp}",algorithm=AKAv1-MD5'
        )
    if auts:
        s += f',auts="{auts}"'
    return s


def client(req):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(CTL)
    c.sendall(json.dumps(req).encode())
    print(c.recv(65536).decode())


if __name__ == "__main__":
    argv = list(sys.argv[1:])
    slot = int(os.environ.get("MTK_IMSD_SLOT", "1"))
    if len(argv) >= 2 and argv[0] in ("--slot", "-s"):
        slot = int(argv[1])
        argv = argv[2:]
    elif argv and argv[0].startswith("--slot="):
        slot = int(argv[0].split("=", 1)[1])
        argv = argv[1:]
    configure_slot(slot)

    cmd = argv[0] if argv else "run"
    if cmd == "send" and len(argv) >= 3:
        client({"cmd": "send", "to": argv[1], "text": " ".join(argv[2:])})
    elif cmd == "dial" and len(argv) >= 2:
        client({"cmd": "dial", "to": argv[1]})
    elif cmd == "answer":
        client({"cmd": "answer"})
    elif cmd == "hangup":
        client({"cmd": "hangup"})
    elif cmd == "dtmf" and len(argv) >= 2:
        client({"cmd": "dtmf", "digit": argv[1]})
    elif cmd == "status":
        client({"cmd": "status"})
    elif cmd == "run":
        Ims().run()
    else:
        print("Usage: mtk-imsd [--slot 1|2] {run|status|dial <num>|answer|hangup|dtmf <d>|send <num> <text>}", file=sys.stderr)
        sys.exit(2)
