"""Minimal TLS listener for the encrypted-C2 step (port 443)."""
import os
import socket
import ssl
import subprocess

CERT = '/tmp/c2_cert.pem'
KEY = '/tmp/c2_key.pem'
if not (os.path.exists(CERT) and os.path.exists(KEY)):
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', KEY, '-out', CERT, '-days', '1',
         '-subj', '/CN=c2.lab'],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', 443))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        tls.recv(1024)
        tls.send(b'ok\n')
        tls.close()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
