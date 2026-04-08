#!/usr/bin/env python3
"""Tunnel Client - runs on Server 2 (exit node, your visible IP)"""

import socket
import struct
import threading
import select
import sys
import time

BUFFER_SIZE = 65536
local_sockets = {}
local_lock = threading.Lock()


def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def send_all(sock, data):
    try:
        sock.sendall(data)
        return True
    except:
        return False


def forward_local_to_tunnel(ch_id, local_sock, tunnel_sock, tlock):
    """Read from local connection and send to tunnel"""
    try:
        while True:
            ready, _, _ = select.select([local_sock], [], [], 1)
            if ready:
                data = local_sock.recv(BUFFER_SIZE)
                if not data:
                    break
                pkt = struct.pack('!IBI', ch_id, 0x02, len(data)) + data
                with tlock:
                    if not send_all(tunnel_sock, pkt):
                        break
    except:
        pass
    finally:
        # Send close
        try:
            pkt = struct.pack('!IB', ch_id, 0x03)
            with tlock:
                send_all(tunnel_sock, pkt)
        except:
            pass
        with local_lock:
            local_sockets.pop(ch_id, None)
        try:
            local_sock.close()
        except:
            pass


def run_client(server_host, server_port):
    while True:
        try:
            print(f"[client] Connecting to {server_host}:{server_port}...")
            tunnel = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tunnel.connect((server_host, server_port))
            tunnel.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            print(f"[client] Connected!")

            tlock = threading.Lock()

            while True:
                # Read command from tunnel
                hdr = recv_exact(tunnel, 5)
                if not hdr:
                    print("[client] Tunnel disconnected")
                    break

                ch_id, cmd = struct.unpack('!IB', hdr)

                if cmd == 0x01:  # CONNECT
                    port_addr = recv_exact(tunnel, 4)
                    if not port_addr:
                        break
                    dst_port, addr_len = struct.unpack('!HH', port_addr)
                    addr_data = recv_exact(tunnel, addr_len)
                    if not addr_data:
                        break
                    dst_addr = addr_data.decode()

                    # Connect to target
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(10)
                        s.connect((dst_addr, dst_port))
                        s.settimeout(None)
                        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                        with local_lock:
                            local_sockets[ch_id] = s

                        # Send CONNECT OK to server
                        pkt = struct.pack('!IB', ch_id, 0x05)
                        with tlock:
                            send_all(tunnel, pkt)

                        t = threading.Thread(
                            target=forward_local_to_tunnel,
                            args=(ch_id, s, tunnel, tlock),
                            daemon=True
                        )
                        t.start()

                    except Exception as e:
                        print(f"[client] Connect failed: {dst_addr}:{dst_port} - {e}")
                        pkt = struct.pack('!IB', ch_id, 0x04)
                        with tlock:
                            send_all(tunnel, pkt)

                elif cmd == 0x02:  # DATA
                    len_data = recv_exact(tunnel, 4)
                    if not len_data:
                        break
                    dlen = struct.unpack('!I', len_data)[0]
                    data = recv_exact(tunnel, dlen)
                    if not data:
                        break

                    with local_lock:
                        s = local_sockets.get(ch_id)
                    if s:
                        try:
                            s.sendall(data)
                        except:
                            pass

                elif cmd == 0x03:  # CLOSE
                    with local_lock:
                        s = local_sockets.pop(ch_id, None)
                    if s:
                        try:
                            s.close()
                        except:
                            pass

        except Exception as e:
            print(f"[client] Error: {e}")

        print("[client] Reconnecting in 3s...")
        time.sleep(3)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} SERVER1_IP[:PORT]")
        print(f"  Default port: 9051")
        sys.exit(1)

    parts = sys.argv[1].split(':')
    host = parts[0]
    port = int(parts[1]) if len(parts) > 1 else 9051

    print("=== Tunnel Client (Exit Node) ===")
    print(f"Traffic will exit from THIS machine's IP")
    run_client(host, port)
