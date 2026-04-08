#!/usr/bin/env python3
"""Tunnel Server - runs on Server 1 (the one you put in Burp)"""

import socket
import struct
import threading
import select
import sys
import time

SOCKS_PORT = 9050       # Burp connects here
TUNNEL_PORT = 9051      # Client (Server 2) connects here
BUFFER_SIZE = 65536

tunnel_client = None
tunnel_lock = threading.Lock()
channel_map = {}
channel_lock = threading.Lock()
channel_counter = 0
counter_lock = threading.Lock()


def get_channel_id():
    global channel_counter
    with counter_lock:
        channel_counter = (channel_counter + 1) % 0xFFFFFFFF
        return channel_counter


def send_tunnel(data):
    with tunnel_lock:
        if tunnel_client:
            try:
                tunnel_client.sendall(data)
                return True
            except:
                return False
    return False


def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle_socks_client(client_sock, addr):
    """Handle SOCKS5 connection from Burp"""
    ch_id = None
    try:
        # SOCKS5 greeting
        data = client_sock.recv(256)
        if not data or data[0] != 0x05:
            client_sock.close()
            return
        # No auth
        client_sock.sendall(b'\x05\x00')

        # SOCKS5 request
        data = client_sock.recv(256)
        if not data or len(data) < 7:
            client_sock.close()
            return

        ver, cmd, rsv, atyp = data[0], data[1], data[2], data[3]
        if cmd != 0x01:  # only CONNECT
            client_sock.sendall(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
            client_sock.close()
            return

        if atyp == 0x01:  # IPv4
            dst_addr = socket.inet_ntoa(data[4:8])
            dst_port = struct.unpack('!H', data[8:10])[0]
        elif atyp == 0x03:  # Domain
            dlen = data[4]
            dst_addr = data[5:5+dlen].decode()
            dst_port = struct.unpack('!H', data[5+dlen:5+dlen+2])[0]
        elif atyp == 0x04:  # IPv6
            dst_addr = socket.inet_ntop(socket.AF_INET6, data[4:20])
            dst_port = struct.unpack('!H', data[20:22])[0]
        else:
            client_sock.close()
            return

        ch_id = get_channel_id()

        # Register channel with an event to wait for connect result
        connect_event = threading.Event()
        connect_result = [False]  # mutable container for result

        with channel_lock:
            channel_map[ch_id] = {
                'sock': client_sock,
                'event': connect_event,
                'result': connect_result,
            }

        # Send connect request to tunnel client
        # Protocol: [4 bytes channel_id][1 byte cmd][2 bytes port][2 bytes addr_len][addr]
        addr_bytes = dst_addr.encode()
        header = struct.pack('!IBHH', ch_id, 0x01, dst_port, len(addr_bytes))
        if not send_tunnel(header + addr_bytes):
            client_sock.sendall(b'\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00')
            client_sock.close()
            with channel_lock:
                channel_map.pop(ch_id, None)
            return

        # Wait for tunnel client to confirm connection (max 15s)
        connect_event.wait(timeout=15)
        if not connect_result[0]:
            client_sock.sendall(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
            client_sock.close()
            with channel_lock:
                channel_map.pop(ch_id, None)
            ch_id = None
            return

        # Replace channel entry with just the socket now
        with channel_lock:
            channel_map[ch_id] = client_sock

        # Reply success to SOCKS client
        client_sock.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')

        # Forward data from SOCKS client to tunnel
        while True:
            ready, _, _ = select.select([client_sock], [], [], 1)
            if ready:
                data = client_sock.recv(BUFFER_SIZE)
                if not data:
                    break
                # Protocol: [4 bytes channel_id][1 byte cmd=0x02 DATA][4 bytes length][data]
                pkt = struct.pack('!IBI', ch_id, 0x02, len(data)) + data
                if not send_tunnel(pkt):
                    break

    except Exception:
        pass
    finally:
        if ch_id is not None:
            try:
                pkt = struct.pack('!IB', ch_id, 0x03)
                send_tunnel(pkt)
            except:
                pass
            with channel_lock:
                channel_map.pop(ch_id, None)
        try:
            client_sock.close()
        except:
            pass


def handle_tunnel_recv():
    """Receive data from tunnel client and forward to SOCKS clients"""
    global tunnel_client
    while True:
        tc = None
        with tunnel_lock:
            tc = tunnel_client
        if not tc:
            time.sleep(0.5)
            continue
        try:
            # Read header: [4 bytes channel_id][1 byte cmd]
            hdr = recv_exact(tc, 5)
            if not hdr:
                print("[tunnel] Client disconnected")
                with tunnel_lock:
                    tunnel_client = None
                continue

            ch_id, cmd = struct.unpack('!IB', hdr)

            if cmd == 0x02:  # DATA
                len_data = recv_exact(tc, 4)
                if not len_data:
                    continue
                dlen = struct.unpack('!I', len_data)[0]
                data = recv_exact(tc, dlen)
                if not data:
                    continue
                with channel_lock:
                    entry = channel_map.get(ch_id)
                # entry can be a dict (waiting for connect) or a socket (connected)
                sock = entry if isinstance(entry, socket.socket) else None
                if sock:
                    try:
                        sock.sendall(data)
                    except:
                        pass

            elif cmd == 0x03:  # CLOSE
                with channel_lock:
                    entry = channel_map.pop(ch_id, None)
                sock = entry if isinstance(entry, socket.socket) else None
                if sock:
                    try:
                        sock.close()
                    except:
                        pass

            elif cmd == 0x04:  # CONNECT FAILED
                with channel_lock:
                    entry = channel_map.pop(ch_id, None)
                if isinstance(entry, dict):
                    entry['result'][0] = False
                    entry['event'].set()
                elif isinstance(entry, socket.socket):
                    try:
                        entry.close()
                    except:
                        pass

            elif cmd == 0x05:  # CONNECT OK
                with channel_lock:
                    entry = channel_map.get(ch_id)
                if isinstance(entry, dict):
                    entry['result'][0] = True
                    entry['event'].set()

        except Exception as e:
            print(f"[tunnel] Error: {e}")
            with tunnel_lock:
                tunnel_client = None
            time.sleep(1)


def tunnel_listener():
    """Accept tunnel client connections"""
    global tunnel_client
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', TUNNEL_PORT))
    srv.listen(1)
    print(f"[tunnel] Listening on 0.0.0.0:{TUNNEL_PORT}")
    while True:
        conn, addr = srv.accept()
        print(f"[tunnel] Client connected from {addr}")
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with tunnel_lock:
            if tunnel_client:
                try:
                    tunnel_client.close()
                except:
                    pass
            tunnel_client = conn


def socks_listener():
    """Accept SOCKS5 connections from Burp"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', SOCKS_PORT))
    srv.listen(50)
    print(f"[socks] Listening on 0.0.0.0:{SOCKS_PORT}")
    while True:
        conn, addr = srv.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t = threading.Thread(target=handle_socks_client, args=(conn, addr), daemon=True)
        t.start()


if __name__ == '__main__':
    print("=== Tunnel Server ===")
    print(f"SOCKS5 port: {SOCKS_PORT} (put this in Burp)")
    print(f"Tunnel port: {TUNNEL_PORT} (client connects here)")

    threading.Thread(target=tunnel_listener, daemon=True).start()
    threading.Thread(target=handle_tunnel_recv, daemon=True).start()
    socks_listener()
