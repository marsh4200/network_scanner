"""Put names and types on scanned addresses (mDNS, UPnP, NetBIOS, common ports).

Blocking and free of Home Assistant imports: call identify() from the executor.
Everything read here comes from other devices, so it is treated as untrusted.
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import socket
import struct
import subprocess
import time
import urllib.request
from urllib.parse import urlparse
from xml.etree import ElementTree

PORTS = {22: "SSH", 53: "DNS", 80: "Web", 139: "File share", 443: "Secure web",
         445: "File share", 515: "Printing", 554: "Camera stream", 631: "Printing",
         3389: "Remote desktop", 5000: "Web app", 8008: "Cast", 8009: "Cast",
         8080: "Web", 8123: "Home Assistant", 9100: "Printing", 62078: "iPhone sync"}

MDNS_SERVICES = ["_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp",
                 "_printer._tcp", "_hap._tcp", "_companion-link._tcp", "_smb._tcp",
                 "_spotify-connect._tcp", "_sonos._tcp", "_workstation._tcp",
                 "_http._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp",
                 "_device-info._tcp"]


def clean(text):
    """Names come from untrusted devices: drop control characters, cap length."""
    return re.sub(r"[\x00-\x1f\x7f]", "", str(text or "")).strip()[:80]


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # sends nothing; picks the interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def open_ports(ip):
    found = []
    for port in PORTS:
        with socket.socket() as s:
            s.settimeout(0.35)
            if s.connect_ex((ip, port)) == 0:
                found.append(port)
    return found


def netbios_name(ip):
    """Ask a Windows PC or NAS for its computer name (UDP 137)."""
    query = struct.pack(">6H", 0x1337, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">2H", 0x21, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.8)
        try:
            s.sendto(query, (ip, 137))
            data = s.recv(2048)
            for i in range(data[56]):
                entry = data[57 + i * 18: 75 + i * 18]
                if entry[15] == 0 and not entry[16] & 0x80:
                    return clean(entry[:15].decode("ascii", "replace"))
        except (OSError, IndexError):
            pass
    return ""


def _dns_name(data, pos):
    labels, end, jumps = [], None, 0
    while True:
        n = data[pos]
        if n & 0xC0 == 0xC0:
            end = end or pos + 2
            pos = ((n & 0x3F) << 8) | data[pos + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("loop")
        elif n:
            labels.append(data[pos + 1: pos + 1 + n].decode("utf-8", "replace"))
            pos += 1 + n
        else:
            return labels, end or pos + 1


def parse_dns(data):
    """Return (name_labels, type, value) for every record in an mDNS packet."""
    records = []
    try:
        _, _, qd, an, ns, ar = struct.unpack(">6H", data[:12])
        pos = 12
        for _ in range(qd):
            pos = _dns_name(data, pos)[1] + 4
        for _ in range(an + ns + ar):
            name, pos = _dns_name(data, pos)
            rtype, _, _, length = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            value = None
            if rtype == 12:
                value = _dns_name(data, pos)[0]
            elif rtype == 16:
                value, p = {}, pos
                while p < pos + length:
                    item = data[p + 1: p + 1 + data[p]].decode("utf-8", "replace")
                    p += 1 + data[p]
                    key, _, val = item.partition("=")
                    value[key.lower()] = val
            elif rtype == 33:
                value = _dns_name(data, pos + 6)[0]
            elif rtype == 1 and length == 4:
                value = socket.inet_ntoa(data[pos:pos + 4])
            records.append((name, rtype, value))
            pos += length
    except (IndexError, ValueError, struct.error):
        pass
    return records


def _question(name, rtype):
    q = b"".join(bytes([len(p.encode())]) + p.encode() for p in name.split("."))
    # 0x8001 asks for a direct (unicast) reply
    return struct.pack(">6H", 0, 0, 1, 0, 0, 0) + q + b"\x00" + struct.pack(">2H", rtype, 0x8001)


def mdns(ips, seconds=3.0):
    """Friendly names and advertised services, per IP (Apple, Cast, printers...)."""
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("", 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip()))
        except OSError:
            pass
        queries = [_question(f"{svc}.local", 12) for svc in MDNS_SERVICES]
        for q in queries:
            try:
                s.sendto(q, ("224.0.0.251", 5353))
            except OSError:
                pass
        for ip in ips:  # reverse lookup asked directly of each device
            try:
                s.sendto(_question(".".join(reversed(ip.split("."))) + ".in-addr.arpa", 12), (ip, 5353))
            except OSError:
                pass
        end = time.time() + seconds
        while time.time() < end:
            s.settimeout(max(end - time.time(), 0.05))
            try:
                data, (ip, _) = s.recvfrom(9000)
            except socket.timeout:
                break
            except OSError:
                continue
            info = found.setdefault(ip, {"host": "", "friendly": "", "model": "", "services": set()})
            for name, rtype, value in parse_dns(data):
                for svc in MDNS_SERVICES:
                    if svc.split(".")[0] in name:
                        info["services"].add(svc.split(".")[0])
                if rtype == 12 and name[-2:] == ["in-addr", "arpa"] and value:
                    info["host"] = clean(value[0])
                elif rtype == 33 and value:
                    info["host"] = info["host"] or clean(value[0])
                elif rtype == 16 and value:
                    info["friendly"] = info["friendly"] or clean(value.get("fn"))
                    info["model"] = info["model"] or clean(value.get("md") or value.get("model") or value.get("ty"))
                elif rtype == 12 and value and name[0] in ("_airplay", "_smb", "_companion-link"):
                    info["friendly"] = info["friendly"] or clean(value[0])
    return found


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url, limit=65536):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(url, timeout=1.5) as r:
            return r.read(limit)
    except Exception:  # anything a strange device sends back
        return b""


def ssdp(seconds=2.5):
    """UPnP devices: TVs, routers, speakers, consoles."""
    message = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    urls = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip()))
            s.sendto(message, ("239.255.255.250", 1900))
        except OSError:
            return {}
        end = time.time() + seconds
        while time.time() < end:
            s.settimeout(max(end - time.time(), 0.05))
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                break
            except OSError:
                continue
            m = re.search(rb"(?im)^location:\s*(\S+)", data)
            if m:
                url = m[1].decode("ascii", "replace")
                # only fetch from the device that answered
                if url.startswith("http://") and urlparse(url).hostname == ip:
                    urls.setdefault(ip, set()).add(url)
    found = {}
    for ip, links in urls.items():
        for url in sorted(links)[:3]:
            xml = fetch(url)
            if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
                continue
            try:
                root = ElementTree.fromstring(xml)
            except ElementTree.ParseError:
                continue
            tags = {e.tag.split("}")[-1]: clean(e.text) for e in reversed(list(root.iter()))}
            if tags.get("friendlyName"):
                found[ip] = {"friendly": tags["friendlyName"], "model": tags.get("modelName", ""),
                             "maker": tags.get("manufacturer", ""), "type": tags.get("deviceType", "")}
                break
    return found


def web_title(ip, ports):
    if 80 not in ports:
        return ""
    m = re.search(rb"<title[^>]*>([^<]{1,80})", fetch(f"http://{ip}/"), re.I)
    title = clean(m[1].decode("utf-8", "replace")) if m else ""
    return "" if re.search(r"^(\d{3}\b|index|login|welcome|document)", title, re.I) else title


def guess_type(d, services, upnp_type, is_router):
    if is_router:
        return "Router"
    text = " ".join([d["name"], d["vendor"], d["model"], upnp_type]).lower()
    ports = set(d["ports"])
    rules = [
        ("Printer", ports & {515, 631, 9100} or services & {"_ipp", "_printer"} or re.search(r"printer|laserjet|officejet|brother|epson", text)),
        ("Camera", 554 in ports or re.search(r"camera|hikvision|dahua|reolink|wyze|\bcam\b", text)),
        ("Speaker", "_sonos" in services or re.search(r"sonos|speaker|homepod|echo", text)),
        ("TV / Streaming", services & {"_googlecast", "_androidtvremote2"} or ports & {8008, 8009} or re.search(r"\btv\b|roku|chromecast|bravia|mediarenderer|fire ?stick", text)),
        ("Games console", re.search(r"playstation|xbox|nintendo|sony interactive", text)),
        ("Phone / Tablet", 62078 in ports or re.search(r"iphone|ipad|android|galaxy|pixel|oneplus", text)),
        ("Computer", ports & {445, 3389, 139} or services & {"_smb", "_workstation"} or re.search(r"macbook|imac|laptop|desktop|\bpc\b", text)),
        ("Network gear", re.search(r"ubiquiti|tp-link|netgear|mikrotik|cisco|aruba|linksys|eero", text)),
        ("Smart home", "_hap" in services or 8123 in ports or re.search(r"espressif|tuya|shelly|philips|signify|nest|ring", text)),
        ("Phone / Tablet", False),
    ]
    return next((kind for kind, hit in rules if hit), "Unknown")


def gateway():
    try:
        output = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    match = re.search(r"default via ([\d.]+)", output)
    return match[1] if match else ""


def identify(hosts):
    """Take [{ip, vendor, hostname}], return {ip: {name, type, model, services, web}}."""
    ips = [host["ip"] for host in hosts]
    if not ips:
        return {}
    with cf.ThreadPoolExecutor(32) as pool:
        multicast, upnp_job = pool.submit(mdns, ips), pool.submit(ssdp)
        netbios = dict(zip(ips, pool.map(netbios_name, ips)))
        ports = dict(zip(ips, pool.map(open_ports, ips)))
        titles = dict(zip(ips, pool.map(lambda ip: web_title(ip, ports[ip]), ips)))
        multi, upnp = multicast.result(), upnp_job.result()

    router = gateway()
    result = {}
    for host in hosts:
        ip = host["ip"]
        m, u = multi.get(ip, {}), upnp.get(ip, {})
        name = m.get("friendly") or u.get("friendly") or m.get("host") or netbios[ip] or titles[ip]
        model = m.get("model") or u.get("model", "")
        facts = {
            "name": name or "",
            "vendor": host.get("vendor") or u.get("maker", ""),
            "model": model,
            "ports": ports[ip],
        }
        facts["name"] = facts["name"] or host.get("hostname", "")
        kind = guess_type(facts, m.get("services", set()), u.get("type", ""), ip == router)
        result[ip] = {
            "name": name or "",
            "type": "" if kind == "Unknown" else kind,
            "model": model,
            "services": list(dict.fromkeys(PORTS[port] for port in ports[ip])),
            "web": "http" if 80 in ports[ip] else "https" if 443 in ports[ip] else "",
        }
    return result
