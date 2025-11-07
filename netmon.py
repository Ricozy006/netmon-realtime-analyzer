#!/usr/bin/env python3
import argparse
import json
import os
import signal
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Optional, Tuple

import numpy as np
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import box
from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw

try:
    from sklearn.ensemble import IsolationForest
except Exception:
    IsolationForest = None  # ML reste optionnel

console = Console()

ISO = "%Y-%m-%dT%H:%M:%S.%fZ"

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime(ISO)

@dataclass
class Alert:
    ts: str
    type: str
    severity: str
    src: Optional[str] = None
    dst: Optional[str] = None
    sport: Optional[int] = None
    dport: Optional[int] = None
    proto: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

class SlidingStats:
    """Statistiques glissantes par clé (ex: par IP source).
    Calcule moyennes/écarts-types pour z-score simple.
    """
    def __init__(self, window_seconds: int = 60):
        self.window = window_seconds
        self.samples: Dict[str, Deque[Tuple[float, float]]] = defaultdict(deque)

    def add(self, key: str, value: float, ts: float):
        dq = self.samples[key]
        dq.append((ts, value))
        cutoff = ts - self.window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def zscore(self, key: str) -> Optional[float]:
        dq = self.samples.get(key)
        if not dq or len(dq) < 5:
            return None
        vals = np.array([v for _, v in dq], dtype=float)
        mu = float(vals.mean())
        sigma = float(vals.std(ddof=0))
        if sigma == 0:
            return None
        return (vals[-1] - mu) / sigma

class SignatureDetector:
    def __init__(self, rules: Dict[str, Any]):
        self.r = rules.get("signature", {})
        self.sensitive_ports = set(self.r.get("sensitive_ports", [22, 23, 2323, 3389, 445]))
        self.max_dns_qname_len = int(self.r.get("max_dns_qname_len", 70))
        self.min_dns_entropy = float(self.r.get("min_dns_entropy", 3.6))
        self.syn_burst_threshold = int(self.r.get("syn_burst_threshold", 120))
        self.scan_src_unique_dports_30s = int(self.r.get("scan_src_unique_dports_30s", 200))
        self.icmp_pps_threshold = int(self.r.get("icmp_pps_threshold", 500))
        self.large_transfer_bytes = int(self.r.get("large_transfer_bytes", 5_000_000))

        self.syn_counts: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self.dst_bytes_30s: Dict[Tuple[str, str, int], Deque[Tuple[float, int]]] = defaultdict(deque)
        self.scan_tracker: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.icmp_tracker: Deque[float] = deque()

    @staticmethod
    def _entropy(s: bytes) -> float:
        if not s:
            return 0.0
        counts = np.bincount(np.frombuffer(s, dtype=np.uint8), minlength=256)
        p = counts[counts > 0] / counts.sum()
        return float(-(p * np.log2(p)).sum())

    def check(self, pkt) -> Optional[Alert]:
        ts = time.time()
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            return None
        src = ip.src
        dst = ip.dst
        proto = None
        sport = None
        dport = None

        if pkt.haslayer(TCP):
            proto = "TCP"
            t = pkt.getlayer(TCP)
            sport, dport = int(t.sport), int(t.dport)
            # SYN burst tracking
            if t.flags & 0x02:  # SYN
                key = (src, dst)
                dq = self.syn_counts[key]
                dq.append(ts)
                cutoff = ts - 30
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if len(dq) >= self.syn_burst_threshold:
                    return Alert(ts=now_iso(), type="SYN_BURST", severity="high", src=src, dst=dst, dport=dport, proto=proto, details={"count_30s": len(dq)})

            # Scan de ports (unique dports sur 30s)
            key_scan = src
            dqs = self.scan_tracker[key_scan]
            dqs.append((ts, dport))
            cutoff = ts - 30
            while dqs and dqs[0][0] < cutoff:
                dqs.popleft()
            unique_dports = len({p for _, p in dqs})
            if unique_dports >= self.scan_src_unique_dports_30s:
                return Alert(ts=now_iso(), type="FAST_PORT_SCAN", severity="medium", src=src, dst=dst, dport=dport, proto=proto, details={"unique_dports_30s": unique_dports})

            # Ports sensibles
            if dport in self.sensitive_ports:
                return Alert(ts=now_iso(), type="SENSITIVE_PORT_ACCESS", severity="medium", src=src, dst=dst, dport=dport, proto=proto)

            # Transferts volumineux (somme des payloads TCP vers dst)
            payload_len = int(len(pkt.getlayer(Raw).load)) if pkt.haslayer(Raw) else 0
            key_bytes = (src, dst, dport)
            dq = self.dst_bytes_30s[key_bytes]
            dq.append((ts, payload_len))
            cutoff = ts - 30
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            total = sum(v for _, v in dq)
            if total >= self.large_transfer_bytes:
                return Alert(ts=now_iso(), type="LARGE_TRANSFER", severity="low", src=src, dst=dst, dport=dport, proto=proto, details={"bytes_30s": total})

        elif pkt.haslayer(UDP):
            proto = "UDP"
            u = pkt.getlayer(UDP)
            sport, dport = int(u.sport), int(u.dport)

        if pkt.haslayer(DNS) and pkt.getlayer(DNS).qd is not None:
            dns = pkt.getlayer(DNS)
            q: DNSQR = dns.qd
            qname = (q.qname or b"") if isinstance(q.qname, (bytes, bytearray)) else str(q.qname).encode()
            qlen = len(qname)
            ent = self._entropy(qname)
            if qlen >= self.max_dns_qname_len or ent >= self.min_dns_entropy:
                return Alert(ts=now_iso(), type="DNS_TUNNEL_SUSPECT", severity="high", src=src, dst=dst, sport=sport, dport=dport or 53, proto="UDP", details={"qname_len": qlen, "entropy": round(ent, 2)})

        if pkt.haslayer(ICMP):
            self.icmp_tracker.append(ts)
            cutoff = ts - 1
            while self.icmp_tracker and self.icmp_tracker[0] < cutoff:
                self.icmp_tracker.popleft()
            if len(self.icmp_tracker) >= self.icmp_pps_threshold:
                return Alert(ts=now_iso(), type="ICMP_FLOOD", severity="medium", src=src, dst=dst, proto="ICMP", details={"pps": len(self.icmp_tracker)})

        return None

class MLAnomalyDetector:
    def __init__(self, cfg: Dict[str, Any]):
        ml = cfg.get("ml", {})
        self.enabled = bool(ml.get("enabled", False)) and IsolationForest is not None
        self.warmup = int(ml.get("warmup_samples", 800))
        self.retrain_every = int(ml.get("retrain_every", 2000))
        self.contamination = float(ml.get("contamination", 0.02))
        self.model: Optional[IsolationForest] = None
        self.buffer: Deque[np.ndarray] = deque(maxlen=max(self.retrain_every * 2, self.warmup * 2))
        self.seen = 0

    @staticmethod
    def _pkt_features(pkt) -> Optional[np.ndarray]:
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            return None
        size = len(pkt)
        l4_tcp = pkt.haslayer(TCP)
        l4_udp = pkt.haslayer(UDP)
        l4_icmp = pkt.haslayer(ICMP)
        flags = 0
        if l4_tcp:
            t = pkt.getlayer(TCP)
            flags = int(t.flags)
        raw_len = len(pkt.getlayer(Raw).load) if pkt.haslayer(Raw) else 0
        ttl = getattr(ip, 'ttl', getattr(ip, 'hlim', 0))
        # simple features
        return np.array([
            size,
            raw_len,
            ttl,
            1.0 if l4_tcp else 0.0,
            1.0 if l4_udp else 0.0,
            1.0 if l4_icmp else 0.0,
            (flags & 0x02) > 0,  # SYN
            (flags & 0x10) > 0,  # ACK
            (flags & 0x01) > 0,  # FIN
            (flags & 0x04) > 0,  # RST
        ], dtype=float)

    def maybe_train(self):
        if not self.enabled:
            return
        if self.model is None and len(self.buffer) >= self.warmup:
            X = np.vstack(self.buffer)
            self.model = IsolationForest(n_estimators=200, contamination=self.contamination, random_state=42)
            self.model.fit(X)
        elif self.model is not None and self.seen % self.retrain_every == 0 and len(self.buffer) >= self.warmup:
            X = np.vstack(self.buffer)
            self.model.set_params(contamination=self.contamination)
            self.model.fit(X)

    def check(self, pkt) -> Optional[Alert]:
        if not self.enabled:
            return None
        feats = self._pkt_features(pkt)
        if feats is None:
            return None
        self.buffer.append(feats)
        self.seen += 1
        self.maybe_train()
        if self.model is None:
            return None
        pred = self.model.predict([feats])[0]  # -1 anomaly, 1 normal
        if pred == -1:
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            src, dst = ip.src, ip.dst
            proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "ICMP" if pkt.haslayer(ICMP) else "IP"
            sport = int(pkt[TCP].sport) if pkt.haslayer(TCP) else int(pkt[UDP].sport) if pkt.haslayer(UDP) else None
            dport = int(pkt[TCP].dport) if pkt.haslayer(TCP) else int(pkt[UDP].dport) if pkt.haslayer(UDP) else None
            return Alert(ts=now_iso(), type="ML_ANOMALY", severity="medium", src=src, dst=dst, sport=sport, dport=dport, proto=proto)
        return None

class ZScoreHeuristics:
    def __init__(self, cfg: Dict[str, Any]):
        s = cfg.get("stats", {})
        self.window = int(s.get("zscore_window", 60))
        self.threshold = float(s.get("zscore_threshold", 4.0))
        self.bytes_stats = SlidingStats(self.window)
        self.pps_stats = SlidingStats(self.window)
        self.last_ts: Dict[str, float] = {}

    def check(self, pkt) -> Optional[Alert]:
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            return None
        src = ip.src
        ts = time.time()
        # bytes per src
        self.bytes_stats.add(src, float(len(pkt)), ts)
        zb = self.bytes_stats.zscore(src)
        if zb is not None and zb >= self.threshold:
            return Alert(ts=now_iso(), type="BYTES_ZSCORE_SPIKE", severity="low", src=src, details={"z": round(zb, 2)})
        # pps per src
        last = self.last_ts.get(src)
        if last is not None:
            dt = ts - last
            if dt > 0:
                pps = 1.0 / dt
                self.pps_stats.add(src, pps, ts)
                zp = self.pps_stats.zscore(src)
                if zp is not None and zp >= self.threshold:
                    return Alert(ts=now_iso(), type="PPS_ZSCORE_SPIKE", severity="low", src=src, details={"z": round(zp, 2)})
        self.last_ts[src] = ts
        return None

class AlertSink:
    def __init__(self, json_out: Optional[str] = None):
        self.json_out = json_out
        self.file = open(json_out, "a", encoding="utf-8") if json_out else None
        self.count = 0

    def emit(self, alert: Alert):
        self.count += 1
        console.print(Panel.fit(Text(alert.to_json()), title=f"ALERT #{self.count}", border_style="red", box=box.HEAVY))
        if self.file:
            self.file.write(alert.to_json() + "\n")
            self.file.flush()

    def close(self):
        if self.file:
            self.file.close()

class NetMon:
    def __init__(self, rules: Dict[str, Any], json_out: Optional[str] = None):
        self.sig = SignatureDetector(rules)
        self.zs = ZScoreHeuristics(rules)
        self.ml = MLAnomalyDetector(rules)
        self.sink = AlertSink(json_out)
        self.running = True

    def process_packet(self, pkt):
        for det in (self.sig, self.zs, self.ml):
            try:
                alert = det.check(pkt)
            except Exception as e:
                console.log(f"[yellow]Detector error:[/yellow] {e}")
                continue
            if alert:
                self.sink.emit(alert)

    def run_live(self, iface: str, bpf: Optional[str] = None):
        console.rule(f"NetMon live sur [bold]{iface}[/bold] — Ctrl+C pour arrêter")
        def _cb(pkt):
            self.process_packet(pkt)
        sniff(iface=iface, prn=_cb, store=False, filter=bpf)

    def run_pcap(self, file: str, bpf: Optional[str] = None, speed: float = 0.0):
        console.rule(f"NetMon lecture PCAP [bold]{file}[/bold]")
        pkts = rdpcap(file)
        last_ts = None
        for pkt in pkts:
            self.process_packet(pkt)
            if speed > 0 and hasattr(pkt, 'time'):
                if last_ts is not None:
                    dt = float(pkt.time) - float(last_ts)
                    if dt > 0:
                        time.sleep(min(dt / speed, 0.2))
                last_ts = float(pkt.time)

    def stop(self):
        self.running = False
        self.sink.close()


def load_rules(path: Optional[str]) -> Dict[str, Any]:
    import yaml
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="NetMon — Analyseur de trafic réseau en temps réel")
    sub = p.add_subparsers(dest="mode", required=True)

    live = sub.add_parser("live", help="Capture en direct")
    live.add_argument("-i", "--iface", required=True, help="Interface réseau, ex: eth0")
    live.add_argument("--bpf", default=None, help="Filtre BPF, ex: 'port 53 or tcp'")
    live.add_argument("--rules", default=None, help="Fichier YAML de règles")
    live.add_argument("--json-out", default=None, help="Fichier JSONL pour les alertes")
    live.add_argument("--ml", dest="ml", action=argparse.BooleanOptionalAction, default=False, help="Activer détection ML")

    pcap = sub.add_parser("pcap", help="Lecture d'un fichier PCAP")
    pcap.add_argument("-f", "--file", required=True, help="Chemin du fichier pcap")
    pcap.add_argument("--bpf", default=None, help="Filtre BPF (appliqué à l'affichage)")
    pcap.add_argument("--rules", default=None, help="Fichier YAML de règles")
    pcap.add_argument("--json-out", default=None, help="Fichier JSONL pour les alertes")
    pcap.add_argument("--speed", type=float, default=0.0, help="Relecture à vitesse relative (0 = le plus vite possible)")
    pcap.add_argument("--ml", dest="ml", action=argparse.BooleanOptionalAction, default=False, help="Activer détection ML")

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    rules = load_rules(args.rules)

    # Permettre override de --ml sans modifier le YAML
    if hasattr(args, 'ml') and args.ml:
        rules.setdefault('ml', {})['enabled'] = True
    elif hasattr(args, 'ml') and not args.ml and 'ml' in rules:
        rules['ml']['enabled'] = False

    nm = NetMon(rules, json_out=getattr(args, 'json_out', None))

    def handle_sigint(signum, frame):
        console.print("\n[bold red]Interruption reçue, arrêt…[/bold red]")
        nm.stop()
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sigint)

    if args.mode == "live":
        nm.run_live(args.iface, bpf=args.bpf)
    elif args.mode == "pcap":
        nm.run_pcap(args.file, bpf=args.bpf, speed=args.speed)

if __name__ == "__main__":
    main()
