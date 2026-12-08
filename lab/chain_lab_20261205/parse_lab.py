"""Convert Docker chain-lab PCAP + strace logs into Round526 inputs.

Supports both attacker-originated steps (scan/brute/C2/POST) and
victim-originated steps (reverse shell, DNS exfiltration).

The strace logs are produced with ``-yy`` so every socket fd is annotated
with its protocol and, once connected, its local port:

    connect(3<TCP:[10.77.250.20:40072->10.77.250.10:5555]>, ...)

That lets us recover the 5-tuple even when the tool never calls
``getsockname`` (bash /dev/tcp, nc -z, hydra children).
"""
from __future__ import annotations

import argparse
import csv
import re
from collections import defaultdict
from pathlib import Path

import dpkt

ROOT = Path(__file__).resolve().parent
VICTIM = '10.77.250.10'
VICTIM2 = '10.77.250.30'
ATTACKER = '10.77.250.20'

STEP_FILE = re.compile(
    r'^strace_(s\d+)_(.+)_(attacker|victim)\.log$')
LINE = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
# TCP:[1.2.3.4:5555->5.6.7.8:443] or UDP:[...]
ANN = re.compile(
    r'(TCP|UDP):\[([0-9.]+):(\d+)->([0-9.]+):(\d+)\]')
# connect(3<TCP:[...]>, {sa_family=AF_INET, sin_port=htons(22),
#         sin_addr=inet_addr("10.77.250.10")}, 16)
CONNECT = re.compile(
    r'connect\((\d+)<(TCP|UDP):\[[^\]]*\]>,\s*'
    r'\{[^}]*sin_port=htons\((\d+)\)[^}]*inet_addr\("([^"]+)"\)')
CONNECT_PLAIN = re.compile(
    r'connect\((\d+),\s*\{[^}]*sin_port=htons\((\d+)\)'
    r'[^}]*inet_addr\("([^"]+)"\)')
SIN = re.compile(
    r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)')


def parse_pcap(path):
    """Bidirectional flows; client = sender of the first packet.

    Grouping both directions is required for meaningful orig/resp bytes and
    packet counts: a directional split reports resp_bytes=0 for every
    normal TCP connection.
    """
    flows = {}
    with open(path, 'rb') as fh:
        reader = dpkt.pcap.Reader(fh)
        for ts, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if not isinstance(ip, dpkt.ip.IP):
                    continue
                if isinstance(ip.data, dpkt.tcp.TCP):
                    l4 = ip.data
                    proto = 'tcp'
                elif isinstance(ip.data, dpkt.udp.UDP):
                    l4 = ip.data
                    proto = 'udp'
                else:
                    continue
                sport, dport = l4.sport, l4.dport
                payload = len(bytes(l4.data)) if l4.data else 0
            except Exception:
                continue
            src = '.'.join(map(str, ip.src))
            dst = '.'.join(map(str, ip.dst))
            # Canonical key: endpoints unordered, direction kept in the record.
            key = (proto,) + tuple(sorted([(src, sport), (dst, dport)]))
            rec = flows.get(key)
            if rec is None:
                rec = {'client': src, 'cport': sport,
                       'server': dst, 'server_port': dport, 'proto': proto,
                       'first_ts': ts, 'last_ts': ts,
                       'bytes': defaultdict(int), 'pkts': defaultdict(int)}
                flows[key] = rec
            if ts < rec['first_ts']:
                rec['first_ts'] = ts
            if ts > rec['last_ts']:
                rec['last_ts'] = ts
            rec['bytes'][src] += payload + 40
            rec['pkts'][src] += 1
    return flows


def write_zeek(flows, path):
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        w = csv.writer(fh, delimiter='\t')
        w.writerow(['#fields', 'ts', 'duration', 'id.orig_h', 'id.orig_p',
                    'id.resp_h', 'id.resp_p', 'proto', 'uid', 'orig_bytes',
                    'resp_bytes', 'orig_pkts', 'resp_pkts', 'conn_state',
                    'service', 'history'])
        for i, rec in enumerate(flows.values()):
            client, server = rec['client'], rec['server']
            w.writerow(['', f'{rec["first_ts"]:.6f}',
                        f'{rec["last_ts"] - rec["first_ts"]:.6f}',
                        client, rec['cport'],
                        server, rec['server_port'], rec['proto'], f'C{i}',
                        rec['bytes'].get(client, 0),
                        rec['bytes'].get(server, 0),
                        rec['pkts'].get(client, 0),
                        rec['pkts'].get(server, 0),
                        'SF', '-', 'S'])


def parse_strace(path, side, remote=None):
    """Return deduplicated socket events for one side."""
    local_ip = ATTACKER if side == 'attacker' else VICTIM
    remote_ip = remote or (VICTIM if side == 'attacker' else ATTACKER)
    conns = {}      # (pid, proto, dst, dport) -> first connect time
    tuples = {}     # (pid, proto, sport, dst, dport) -> first seen time
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        m = LINE.match(line)
        if not m:
            continue
        pid_s, ts_s, rest = m.groups()
        pid, ts = int(pid_s), float(ts_s)

        a = ANN.search(rest)
        if a:
            proto, la, lp, ra, rp = a.groups()
            # Keep only the local->remote direction of this side.
            if la == local_ip and ra == remote_ip:
                key = (pid, proto.lower(), int(lp), ra, int(rp))
                tuples.setdefault(key, ts)
            continue

        c = CONNECT.search(rest)
        if c:
            _fd, proto, port, addr = c.groups()
        else:
            c = CONNECT_PLAIN.search(rest)
            if not c:
                continue
            _fd, port, addr = c.groups()
            proto = None
        if addr != remote_ip:
            continue
        # Plain connect(): protocol unknown; infer from the fd annotation
        # on the same line when present, else from the port.
        if proto is None:
            a = re.search(r'(\d+)<(TCP|UDP):', rest)
            proto = a.group(2).lower() if a else (
                'udp' if int(port) == 53 else 'tcp')
        key = (pid, proto.lower(), addr, int(port))
        conns.setdefault(key, ts)

    events = {}
    for (pid, proto, sport, dst, dport), ts in tuples.items():
        events[(proto, sport, dst, dport)] = {
            'time': ts, 'pid': pid, 'sport': sport, 'dst': dst,
            'dport': dport, 'proto': proto}
    for (pid, proto, dst, dport), ts in conns.items():
        # A connect with no observed local port still counts as an event.
        if any(k[0] == proto and k[2] == dst and k[3] == dport
               for k in events):
            continue
        events[(proto, 0, dst, dport)] = {
            'time': ts, 'pid': pid, 'sport': 0, 'dst': dst,
            'dport': dport, 'proto': proto}
    return list(events.values())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', default=str(ROOT / 'out'))
    ap.add_argument('--flows-only', action='store_true',
                    help='regenerate conn.tsv without touching steps/auditd')
    args = ap.parse_args()
    run = Path(args.run_dir)
    pcap = run / 'lab.pcap'

    if pcap.exists():
        flows = parse_pcap(pcap)
        write_zeek(flows, run / 'conn.tsv')
    else:
        flows = {}
    if args.flows_only:
        print(f'flows {len(flows)}')
        return

    step_logs = []
    for p in run.glob('strace_s*_*.log'):
        m = STEP_FILE.match(p.name)
        if m:
            step_logs.append((int(m.group(1)[1:]), m.group(1), m.group(2),
                              m.group(3), p))
    step_logs.sort(key=lambda x: x[0])

    steps, auditd = [], []
    for _n, step_id, technique, side, path in step_logs:
        remote = VICTIM2 if technique == 'lateral_ssh' else None
        ev = parse_strace(path, side, remote)
        if ev:
            start = min(e['time'] for e in ev)
            end = max(e['time'] for e in ev)
            pid = ev[0]['pid']
        else:
            start = end = 0.0
            pid = 0
        steps.append({'step_id': step_id, 'start': start, 'end': end,
                      'pid': pid, 'technique': technique})
        for e in ev:
            auditd.append({'time': e['time'], 'pid': e['pid'],
                           'syscall': 'connect',
                           'src': ATTACKER if side == 'attacker' else VICTIM,
                           'dst': e['dst'], 'sport': e['sport'],
                           'dport': e['dport'], 'proto': e['proto']})

    with open(run / 'steps.csv', 'w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=['step_id', 'start', 'end', 'pid',
                                          'technique'])
        w.writeheader()
        w.writerows(steps)
    with open(run / 'auditd.csv', 'w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=['time', 'pid', 'syscall', 'src',
                                          'dst', 'sport', 'dport', 'proto'])
        w.writeheader()
        w.writerows(auditd)
    print(f'flows {len(flows)} steps {len(steps)} auditd {len(auditd)}')


if __name__ == '__main__':
    main()
