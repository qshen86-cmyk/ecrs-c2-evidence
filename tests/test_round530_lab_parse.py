"""Round 530: parser tests for strace -yy socket annotations."""
from pathlib import Path

from lab.chain_lab_20261205.parse_lab import (
    ATTACKER, VICTIM, STEP_FILE, parse_strace)


def write_log(tmp_path: Path, lines):
    p = tmp_path / 'strace_s01_reverse_shell_victim.log'
    p.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return p


def test_tcp_local_port_from_write_annotation(tmp_path):
    p = write_log(tmp_path, [
        '39    1796446681.366563 connect(3<TCP:[7388928]>, '
        '{sa_family=AF_INET, sin_port=htons(5555), '
        'sin_addr=inet_addr("10.77.250.20")}, 16) = 0',
        '39    1796446681.367529 write(1<TCP:[10.77.250.10:40072->'
        '10.77.250.20:5555]>, "hi\\n", 3) = 3',
    ])
    ev = parse_strace(p, 'victim')
    assert len(ev) == 1
    assert ev[0]['proto'] == 'tcp'
    assert ev[0]['sport'] == 40072
    assert ev[0]['dst'] == ATTACKER
    assert ev[0]['dport'] == 5555
    assert ev[0]['pid'] == 39


def test_udp_local_port_from_sendto_annotation(tmp_path):
    p = write_log(tmp_path, [
        '78    1796446785.481135 connect(3<UDP:[7404660]>, '
        '{sa_family=AF_INET, sin_port=htons(53), '
        'sin_addr=inet_addr("10.77.250.20")}, 16) = 0',
        '78    1796446785.481300 sendto(3<UDP:[10.77.250.10:49992->'
        '10.77.250.20:53]>, "chunk0", 6, 0, NULL, 0) = 6',
    ])
    ev = parse_strace(p, 'victim')
    assert len(ev) == 1
    assert ev[0]['proto'] == 'udp'
    assert ev[0]['sport'] == 49992
    assert ev[0]['dport'] == 53


def test_connect_without_local_port_is_candidate(tmp_path):
    p = write_log(tmp_path, [
        '9    1796446681.100000 connect(4, {sa_family=AF_INET, '
        'sin_port=htons(22), sin_addr=inet_addr("10.77.250.20")}, 16) = 0',
    ])
    ev = parse_strace(p, 'victim')
    assert len(ev) == 1
    assert ev[0]['sport'] == 0
    assert ev[0]['dport'] == 22


def test_reverse_direction_annotation_ignored(tmp_path):
    p = write_log(tmp_path, [
        '5    1796446681.200000 read(3<TCP:[10.77.250.20:5555->'
        '10.77.250.10:40072]>, "x", 1) = 1',
    ])
    assert parse_strace(p, 'victim') == []


def test_lateral_remote_requires_explicit_peer(tmp_path):
    p = write_log(tmp_path, [
        '7    1796475468.208982 connect(3<TCP:[123]>, '
        '{sa_family=AF_INET, sin_port=htons(22), '
        'sin_addr=inet_addr("10.77.250.30")}, 16) = 0',
        '7    1796475468.209000 write(3<TCP:[10.77.250.10:42384->'
        '10.77.250.30:22]>, "x", 1) = 1',
    ])
    ev = parse_strace(p, 'victim', remote='10.77.250.30')
    assert len(ev) == 1
    assert ev[0]['sport'] == 42384
    assert ev[0]['dport'] == 22
    assert parse_strace(p, 'victim') == []


def test_step_file_pattern():
    m = STEP_FILE.match('strace_s06_dns_exfil_victim.log')
    assert m and m.group(1) == 's06'
    assert m.group(2) == 'dns_exfil'
    assert m.group(3) == 'victim'
    assert VICTIM == '10.77.250.10'
