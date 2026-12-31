from __future__ import annotations

import json
import struct
import urllib.request

def discover_steam_websocket_servers(timeout: float) -> list[tuple[str, int]]:
    url = "https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cmtype=websockets&maxcount=20&format=json"
    with urllib.request.urlopen(url, timeout=timeout) as response:
        directory = json.load(response)["response"]
    if directory.get("success") != 1:
        raise RuntimeError("Steam connection directory returned an unsuccessful response")
    servers = []
    for server in directory.get("serverlist", []):
        if server.get("type") != "websockets" or server.get("realm", "steamglobal") != "steamglobal":
            continue
        endpoint = server.get("endpoint", "")
        host, separator, port = endpoint.rpartition(":")
        if not separator:
            host, port = endpoint, "443"
        if not host.casefold().endswith(".steamserver.net") or not port.isdecimal():
            continue
        address = (host, int(port))
        if 1 <= address[1] <= 65535 and address not in servers:
            servers.append(address)
    if not servers:
        raise RuntimeError("Steam connection directory returned no WebSocket servers")
    return servers

def create_steam_websocket_client(servers: list[tuple[str, int]], timeout: float):
    import gevent
    from gevent import socket, ssl
    from gevent.lock import Semaphore
    from gevent.queue import Queue
    from steam.client import SteamClient
    from steam.protobufs.steammessages_clientserver_login_pb2 import CMsgClientHello
    from wsproto import ConnectionType, WSConnection
    from wsproto.events import AcceptConnection, BytesMessage, CloseConnection, Ping, Request, TextMessage

    class WebSocketConnection:
        def __init__(self):
            self.socket = None
            self.reader = None
            self.recv_queue = Queue()
            self.send_lock = Semaphore()
            self.error = None
            self.tls_context = ssl.create_default_context()
            self.protocol = WSConnection(ConnectionType.CLIENT)

        def connect(self, address):
            self.error = None
            raw_socket = None
            try:
                host, port = address
                raw_socket = socket.create_connection(address, timeout=timeout)
                self.socket = self.tls_context.wrap_socket(raw_socket, server_hostname=host)
                self.protocol = WSConnection(ConnectionType.CLIENT)
                self.socket.sendall(self.protocol.send(Request(host=f"{host}:{port}", target="/cmsocket/")))
                while True:
                    data = self.socket.recv(65536)
                    if not data:
                        raise ConnectionError("Steam closed the WebSocket handshake")
                    self.protocol.receive_data(data)
                    events = list(self.protocol.events())
                    if not events:
                        continue
                    if not isinstance(events[0], AcceptConnection):
                        raise ConnectionError("Steam rejected the WebSocket handshake")
                    self.socket.settimeout(None)
                    self.recv_queue.queue.clear()
                    self.reader = gevent.spawn(self.read_messages, events[1:])
                    return True
            except Exception as exc:
                self.error = str(exc) or exc.__class__.__name__
                return False
            finally:
                if self.reader is None:
                    if self.socket is not None:
                        self.socket.close()
                        self.socket = None
                    if raw_socket is not None:
                        raw_socket.close()

        @property
        def local_address(self):
            return self.socket.getsockname()[0]

        def send(self, event):
            with self.send_lock:
                if self.socket is None:
                    raise ConnectionError("Steam WebSocket is disconnected")
                self.socket.sendall(self.protocol.send(event))

        def put_message(self, message):
            try:
                self.send(BytesMessage(data=message))
            except Exception:
                self.disconnect()
                raise

        def read_messages(self, events):
            message = bytearray()
            try:
                while self.socket is not None:
                    for event in events:
                        if isinstance(event, BytesMessage):
                            message.extend(event.data)
                            if len(message) > 64 * 1024**2:
                                raise ValueError("Steam WebSocket message is too large")
                            if event.message_finished:
                                if len(message) < 4:
                                    raise ValueError("Steam sent a truncated WebSocket message")
                                self.recv_queue.put(bytes(message))
                                message.clear()
                        elif isinstance(event, Ping):
                            self.send(event.response())
                        elif isinstance(event, CloseConnection):
                            self.error = f"Steam closed the WebSocket ({event.code})"
                            if event.code != 1006:
                                self.send(event.response())
                            return
                        elif isinstance(event, TextMessage):
                            raise ValueError("Steam sent a text WebSocket message")
                    data = self.socket.recv(65536)
                    if not data:
                        self.error = "Steam closed the WebSocket"
                        return
                    self.protocol.receive_data(data)
                    events = self.protocol.events()
            except Exception as exc:
                self.error = str(exc) or exc.__class__.__name__
            finally:
                self.disconnect()

        def __iter__(self):
            return iter(self.recv_queue)

        def disconnect(self):
            sock, self.socket = self.socket, None
            if sock is not None:
                sock.close()
                self.recv_queue.put(StopIteration)
            reader, self.reader = self.reader, None
            if reader is not None and reader is not gevent.getcurrent():
                reader.kill(block=False)

    class WebSocketSteamClient(SteamClient):
        def connect(self, *args, **kwargs):
            if super().connect(retry=1):
                # TLS already authenticates and encrypts the connection.
                # Steam's legacy TCP channel-encryption handshake is not used.
                self.channel_secured = True
                # pysteam-client's older EMsg enum does not include ClientHello (9805).
                hello = CMsgClientHello(protocol_version=65580).SerializeToString()
                self.connection.put_message(struct.pack("<II", 0x80000000 | 9805, 0) + hello)
                self.emit(self.EVENT_CHANNEL_SECURED)
                return True
            return False

        def _handle_logon(self, message):
            if message.body.eresult == 1 and not message.header.steamid and message.body.client_supplied_steamid:
                message.header.steamid = message.body.client_supplied_steamid
            super()._handle_logon(message)

    client = WebSocketSteamClient()
    client.connection = WebSocketConnection()
    client.auto_discovery = False
    client.cm_servers.merge_list(servers)
    return client
