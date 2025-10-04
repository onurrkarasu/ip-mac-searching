from __future__ import annotations
import sys
import socket
import argparse
import platform
import subprocess
import threading
import queue
import re
from datetime import datetime

# optional libs
try:
    from scapy.all import ARP, Ether, srp, conf, sr1, IP, ICMP
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

try:
    from mac_vendor_lookup import MacLookup
    MACVEND_OK = True
except Exception:
    MACVEND_OK = False

try:
    import nmap
    NMAP_OK = True
except Exception:
    NMAP_OK = False

# ---------- helpers ----------
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip

def normalize_cidr_arg(arg: str) -> str:
    if "/" in arg:
        return arg
    parts = arg.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return arg

# ---------- ARP scan (scapy) ----------
def arp_scan_cidr(cidr: str, timeout=2):
    devices = []
    if not SCAPY_OK:
        return devices
    conf.verb = 0
    try:
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        arp = ARP(pdst=cidr)
        ans, _ = srp(ether/arp, timeout=timeout, retry=1)
        for snd, rcv in ans:
            ip = rcv.psrc
            mac = rcv.hwsrc
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = ""
            # try lightweight TTL via ICMP
            ttl = None
            try:
                pkt = sr1(IP(dst=ip)/ICMP(), timeout=1, verbose=0)
                if pkt is not None and hasattr(pkt, "ttl"):
                    ttl = int(pkt.ttl)
            except Exception:
                ttl = None
            devices.append({"ip": ip, "mac": mac, "hostname": hostname, "ttl": ttl})
    except PermissionError:
        print("[!] ARP taraması için root/admin yetkisi gerekli.")
    except Exception as e:
        print("[!] ARP scan hata:", e)
    return devices

# ---------- ping sweep fallback ----------
def ping_host(ip: str) -> bool:
    plat = platform.system().lower()
    if plat.startswith("windows"):
        cmd = ["ping", "-n", "1", "-w", "1000", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        out = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out.returncode == 0
    except Exception:
        return False

def ping_sweep(prefix: str, threads_count=120):
    q = queue.Queue()
    for i in range(1, 255):
        q.put(prefix + str(i))
    results = []
    lock = threading.Lock()
    def worker():
        while not q.empty():
            try:
                ip = q.get_nowait()
            except queue.Empty:
                return
            if ping_host(ip):
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    hostname = ""
                with lock:
                    results.append({"ip": ip, "mac": "", "hostname": hostname, "ttl": None})
            q.task_done()
    threads = []
    for _ in range(min(threads_count, 254)):
        t = threading.Thread(target=worker, daemon=True)
        threads.append(t); t.start()
    q.join()
    return results

# ---------- ARP cache lookup (OS dependent) ----------
def get_mac_from_arp_table(ip: str) -> str:
    plat = platform.system().lower()
    try:
        if plat.startswith("windows"):
            # arp -a, parse lines like:  192.168.1.1          00-11-22-33-44-55     dynamic
            p = subprocess.run(["arp", "-a"], capture_output=True, text=True)
            out = p.stdout
            m = re.search(r"(?m)^\s*"+re.escape(ip)+r"\s+([0-9a-fA-F\-:]{17}|[0-9a-fA-F\-:]{14}|[0-9a-fA-F\-:]{17})", out)
            if m:
                return m.group(1).replace("-", ":").lower()
        else:
            # try "ip neigh" first (linux)
            p = subprocess.run(["ip", "neigh"], capture_output=True, text=True)
            out = p.stdout
            if out:
                # lines like: 192.168.1.5 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
                m = re.search(r"(?m)^"+re.escape(ip)+r".*lladdr\s+([0-9a-fA-F:]{17})", out)
                if m:
                    return m.group(1).lower()
            # fallback to arp -n / arp -a
            p = subprocess.run(["arp", "-n", ip], capture_output=True, text=True)
            out = p.stdout
            # linux "arp -n ip" often prints a line with the MAC
            m = re.search(r"([0-9a-fA-F:]{17})", out)
            if m:
                return m.group(1).lower()
            # full arp table
            p = subprocess.run(["arp", "-n"], capture_output=True, text=True)
            out = p.stdout
            m = re.search(r"(?m)^"+re.escape(ip)+r".*\s+([0-9a-fA-F:]{17})", out)
            if m:
                return m.group(1).lower()
    except Exception:
        pass
    return ""

# ---------- mac vendor resolver (tiny fallback) ----------
def resolve_vendor(mac: str) -> str:
    if not mac:
        return ""
    mac_clean = mac.upper().replace("-", ":")
    if MACVEND_OK:
        try:
            m = MacLookup()
            return m.lookup(mac_clean) or ""
        except Exception:
            pass
    # small fallback table (extend as needed)
    oui = mac_clean[:8]
    fallback = {
        "A4:5E:60": "Samsung Electronics",
        "D8:9E:0C": "Apple, Inc.",
        "3C:5A:B4": "Apple, Inc.",
        "FC:FB:FB": "Xiaomi Communications",
        "B8:27:EB": "Raspberry Pi Foundation",
        "DC:4A:3E": "LG Electronics",
        "00:1A:11": "Cisco Systems",
        "00:1E:65": "Dell Inc.",
        "00:1B:21": "HUAWEI",
    }
    return fallback.get(oui, "")

# ---------- optional nmap quick scan ----------
def nmap_scan(ip: str):
    info = {"ports": [], "os": None, "services": []}
    if not NMAP_OK:
        return info
    try:
        nm = nmap.PortScanner()
        nm.scan(ip, arguments='-sS -sV -O --top-ports 50')
        if ip in nm.all_hosts():
            host = nm[ip]
            if 'tcp' in host:
                for p in host['tcp']:
                    state = host['tcp'][p]['state']
                    name = host['tcp'][p].get('name','')
                    info["ports"].append((p, state, name))
                    prod = host['tcp'][p].get('product')
                    if prod:
                        info["services"].append((p, prod))
            if 'osmatch' in host and host['osmatch']:
                info['os'] = host['osmatch'][0]['name']
    except Exception:
        pass
    return info

# ---------- heuristics ----------
def heuristics_guess(dev, vendor, nmap_info):
    reasons = []
    score = 0
    t = "unknown"
    hostname = (dev.get("hostname") or "").lower()
    mac = (dev.get("mac") or "").lower()
    ttl = dev.get("ttl")
    v = (vendor or "").lower()

    if v:
        if any(x in v for x in ("apple", "samsung", "huawei", "xiaomi", "oneplus", "google")):
            reasons.append("MAC vendor suggests mobile vendor: "+vendor)
            score += 40; t = "phone/tablet"
        elif any(x in v for x in ("dell", "hp", "lenovo", "acer", "asus", "microsoft", "intel")):
            reasons.append("MAC vendor suggests PC vendor: "+vendor)
            score += 40; t = "desktop/laptop"
        elif any(x in v for x in ("cisco","ubiquiti","mikrotik","netgear","tplink","linksys","zte")):
            reasons.append("MAC vendor suggests network equipment: "+vendor)
            score += 50; t = "router/switch"
        elif any(x in v for x in ("espressif", "raspberry", "hikvision", "dahua", "axis")):
            reasons.append("MAC vendor suggests IoT/embedded: "+vendor)
            score += 40; t = "iot_device"

    if hostname:
        if re.search(r"iphone|ipad|mobile|android|pixel|galaxy|iphone", hostname):
            reasons.append("hostname mobile gibi görünüyor")
            score += 35; t = "phone/tablet"
        if re.search(r"pc|desktop|laptop|win|windows|ubuntu|debian|macbook|macmini|mac", hostname):
            reasons.append("hostname PC/desktop gibi görünüyor")
            score += 35; t = "desktop/laptop"
        if re.search(r"printer|printer-|hp-printer|epson|canon", hostname):
            reasons.append("hostname yazıcı gibi (printer)")
            score += 50; t = "iot_device"

    if ttl:
        try:
            ttl = int(ttl)
            if ttl <= 64:
                reasons.append(f"TTL {ttl} -> Linux/Android/iOS eğilimi")
                score += 8
            elif ttl >= 100:
                reasons.append(f"TTL {ttl} -> Windows/router eğilimi")
                score += 8
        except Exception:
            pass

    if nmap_info:
        ports = [p for p,st,nm in nmap_info.get("ports",[])]
        if 445 in ports or 139 in ports:
            reasons.append("SMB (445/139) açık -> Windows PC/Server")
            score += 40; t = "desktop/laptop"
        if 5555 in ports:
            reasons.append("ADB (5555) açık -> Android cihaz")
            score += 60; t = "phone/tablet"
        if 5353 in ports:
            reasons.append("mDNS (5353) açık -> Apple/IoT cihaz")
            score += 30
            if "apple" in v:
                t = "phone/tablet"

    base = 12
    score += base
    if score >= 70:
        conf = "high"
    elif score >= 40:
        conf = "medium"
    else:
        conf = "low"
    return t, score, conf, reasons

# ---------- main ----------
def main():
    parser = argparse.ArgumentParser(description="Ağa bağlı cihazları IP+MAC+vendor+type ile listeler.")
    parser.add_argument("network", nargs="?", help="CIDR, örn 192.168.1.0/24 veya tek IP", default=None)
    args = parser.parse_args()

    start = datetime.now()
    print("=== Net Type Scan (MAC dahil) ===")
    if args.network:
        cidr = normalize_cidr_arg(args.network)
    else:
        local_ip = get_local_ip()
        prefix = ".".join(local_ip.split(".")[:3])
        cidr = prefix + ".0/24"
        print(f"[i] Local IP: {local_ip} -> taranacak: {cidr}")

    devices = []
    if SCAPY_OK:
        print("[i] Scapy bulundu: ARP taraması yapılıyor...")
        devices = arp_scan_cidr(cidr)
    else:
        print("[!] Scapy yok: ping sweep çalıştırılıyor, ardından ARP cache'ten MAC çekilecek.")
        if "/" in cidr:
            prefix = cidr.split("/")[0]
            prefix = ".".join(prefix.split(".")[:3]) + "."
            devices = ping_sweep(prefix)
        else:
            print("[!] Lütfen /24 CIDR sağlayın.")
            return

    if not devices:
        print("[!] Cihaz bulunamadı.")
        return

    # Eğer scapy yoksa, ping ile görünen IP'lerin MAC'lerini ARP tablosundan al
    if not SCAPY_OK:
        for d in devices:
            ip = d["ip"]
            mac = get_mac_from_arp_table(ip)
            d["mac"] = mac
            # try reverse DNS if not already present
            if not d.get("hostname"):
                try:
                    d["hostname"] = socket.gethostbyaddr(ip)[0]
                except Exception:
                    d["hostname"] = ""

    # optionally warm mac vendor lookup DB
    if MACVEND_OK:
        try:
            MacLookup().update_vendors()
        except Exception:
            pass

    results = []
    for dev in devices:
        ip = dev.get("ip")
        mac = dev.get("mac") or ""
        hostname = dev.get("hostname") or ""
        vendor = resolve_vendor(mac)
        nmap_info = {}
        if NMAP_OK:
            print(f"[i] Nmap hızlı tarama: {ip}")
            nmap_info = nmap_scan(ip)
        guess, score, conf, reasons = heuristics_guess(dev, vendor, nmap_info)
        results.append({
            "ip": ip, "mac": mac, "hostname": hostname, "vendor": vendor,
            "guess": guess, "score": score, "confidence": conf, "reasons": reasons,
            "nmap": nmap_info or None
        })

    # print nice table
    print("\n{:<16} {:<18} {:<18} {:<12} {:<8}".format("IP","MAC","VENDOR","GUESS","CONF"))
    print("-"*80)
    for r in sorted(results, key=lambda x: socket.inet_aton(x["ip"])):
        print("{:<16} {:<18} {:<18} {:<12} {:<8}".format(
            r["ip"], r["mac"] or "-", (r["vendor"][:18] if r["vendor"] else "-"), r["guess"], r["confidence"]
        ))
        for reason in r["reasons"]:
            print("   -", reason)
        if r.get("nmap"):
            if r["nmap"].get("os"):
                print("   [nmap os]", r["nmap"]["os"])
            if r["nmap"].get("ports"):
                ports = ", ".join(str(p[0]) for p in r["nmap"]["ports"][:8])
                print("   [nmap ports]", ports)
        print()
    elapsed = datetime.now() - start
    print(f"[i] Tamamlandı. Süre: {elapsed.total_seconds():.1f}s")

if __name__ == "__main__":
    main()
