# NetMon — Analyseur de trafic réseau en temps réel (Python)

Outil de surveillance du trafic en temps réel capable de détecter des anomalies et comportements suspects pour une sécurité réseau optimale.
Basé sur **Scapy** pour la capture, **règles + heuristiques (z-score)** pour le bruit de fond et **(optionnel) IsolationForest** pour les anomalies.

---

## 📦 Arborescence
```
netmon/
├─ README.md
├─ requirements.txt
├─ netmon.py
├─ rules.example.yaml
├─ .gitignore
├─ LICENSE
└─ .github/workflows/python.yml
```

## 🚀 Installation
> Requis : Python 3.9+ et privilèges d'admin pour sniffer une interface.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Linux/macOS : installe `libpcap` au besoin (Ubuntu/Debian : `sudo apt-get install -y libpcap-dev`).

## ▶️ Utilisation

### Live (interface)
```bash
sudo python netmon.py live -i eth0 --rules rules.example.yaml --ml
```

### Fichier PCAP
```bash
python netmon.py pcap -f traffic.pcap --rules rules.example.yaml
```

Options utiles :
- `-i/--iface` : interface (`eth0`, `wlan0`, etc.)
- `-f/--file` : chemin PCAP
- `--rules` : fichier YAML de règles/custom
- `--ml/--no-ml` : activer la détection ML (IsolationForest)
- `--json-out alerts.jsonl` : sortie JSONL des alertes
- `--bpf "port 53 or tcp"` : filtre BPF

## 🔍 Détections intégrées
**Signatures & Heuristiques**
- Ports sensibles (22/23/2323/3389/445, etc.)
- SYN burst / scan rapide (unique dports/30s)
- DNS suspects (qname long, haute entropie, NXDOMAIN élevé)
- ICMP flood (pps)
- Transferts volumineux sur 30s (par flux)

**Anomalies ML (optionnel)**
- Caractéristiques simples par paquet (taille, TTL, flags TCP, …)
- IsolationForest entraîné périodiquement (fenêtre glissante).

## 📄 Format d'alerte
```json
{
  "ts": "2025-11-07T10:23:45.123Z",
  "type": "DNS_TUNNEL_SUSPECT",
  "src": "10.0.0.5",
  "dst": "8.8.8.8",
  "sport": 5353,
  "dport": 53,
  "severity": "high",
  "details": {"qname_len": 92, "entropy": 4.1}
}
```

## ⚙️ Règles personnalisées (YAML)
Voir `rules.example.yaml` et adapter seuils/ports.

## 🧪 Tests rapides
- `ping -f` ou `nmap -T4`
- Requête DNS avec domaine très long/obfusqué

## 🔐 Avertissement
NetMon est fourni à des fins défensives et éducatives. Sniffe **uniquement** des réseaux que vous administrez ou avec autorisation.

## 📜 Licence
MIT
