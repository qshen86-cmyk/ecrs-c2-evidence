"""Minimal UDP/53 sinkhole: records exfiltrated DNS labels."""
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 53))
while True:
    data, addr = s.recvfrom(2048)
    print(addr[0], data.decode('latin1'), flush=True)
