#!/usr/bin/env python3
"""Mini lab simulator: opens fake services on localhost so ReconKit can be tried
without any virtual machines.

    python tools/fake_lab.py                # listens on 127.0.0.1
    python recon.py init --network 127.0.0.0/8 --target 127.0.0.1 --non-interactive --force
    python recon.py full --allow-self --engine python --ports 2121,2222,2323,8081,3307,6668 -y

The banners imitate old, vulnerable software (vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8 with
PHP 5.2.4, MySQL 5.0.51a ...). Nothing here is actually vulnerable.
"""
import argparse
import socket
import socketserver
import struct
import threading
import time

SERVICES = {
    2121: ("ftp", b"220 (vsFTPd 2.3.4)\r\n"),
    2222: ("ssh", b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n"),
    2323: ("telnet", b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27Ubuntu 8.04\r\nmetasploitable login: "),
    3307: ("mysql", None),
    6668: ("irc", b":irc.example.lan NOTICE AUTH :*** Looking up your hostname...\r\n"),
}
HTTP_PORT = 8081
HTTP_REPLY = (b"HTTP/1.1 200 OK\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\n"
              b"X-Powered-By: PHP/5.2.4-2ubuntu5.10\r\nContent-Length: 0\r\n\r\n")


def mysql_greeting() -> bytes:
    payload = b"\x0a5.0.51a-3ubuntu5\x00" + b"\x01\x00\x00\x00" + b"abcdefgh\x00" + b"\x2c\xa2" + b"\x08\x02\x00" + b"\x00" * 13
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        port = self.server.server_address[1]
        try:
            if port == HTTP_PORT:
                self.request.settimeout(3)
                self.request.recv(2048)
                self.request.sendall(HTTP_REPLY)
            elif port == 3307:
                self.request.sendall(mysql_greeting())
            else:
                self.request.sendall(SERVICES[port][1])
                time.sleep(0.2)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    servers = []
    for port in list(SERVICES) + [HTTP_PORT]:
        try:
            srv = Server((args.host, port), Handler)
        except OSError as exc:
            print(f"cannot listen on {port}: {exc}")
            continue
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print(f"listening on {args.host}:{port}")
    print("Fake lab running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for s in servers:
            s.shutdown()


if __name__ == "__main__":
    main()
