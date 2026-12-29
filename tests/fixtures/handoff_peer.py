"""Independent AXP handoff peer using the documented wire format and Python TLS."""

from pathlib import Path
import socket
import struct
import sys

from tls_peer import tls_context


JOB = bytes([1]) * 16
HEADER = struct.Struct("!BH")
CHECKPOINT = struct.Struct("!QQ")
MAX_CHUNK = 16_384


def read_exact(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError("incomplete handoff frame")
        data.extend(chunk)
    return data


def read_header(stream):
    return HEADER.unpack(read_exact(stream, HEADER.size))


def send(stream, tag, body):
    stream.sendall(HEADER.pack(tag, len(body)) + body)


def exchange(stream, tag, body, expected):
    send(stream, tag, body)
    kind, length = read_header(stream)
    assert length == CHECKPOINT.size
    assert (kind, *CHECKPOINT.unpack(read_exact(stream, length))) == expected


def client(context, port):
    def connect():
        socket_ = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            return context.wrap_socket(socket_, server_hostname="axp.test")
        except Exception:
            socket_.close()
            raise

    with connect() as stream:
        assert stream.selected_alpn_protocol() == "axp-handoff/0.1"
        exchange(stream, 2, JOB + struct.pack("!Q", 0), (5, 1, 0))
        send(stream, 3, JOB + CHECKPOINT.pack(1, 0) + b"first")
        try:
            assert stream.recv(1) == b"", "unexpected append confirmation"
        except ConnectionResetError:
            pass
    context.set_alpn_protocols(["axp-handoff/0.2"])
    with connect() as stream:
        assert stream.selected_alpn_protocol() == "axp-handoff/0.2"
        exchange(stream, 1, JOB, (4, 1, 5))
        exchange(stream, 7, JOB + CHECKPOINT.pack(1, 4), (6, 1, 5))
        exchange(stream, 7, JOB + CHECKPOINT.pack(1, 5), (5, 2, 5))
        exchange(stream, 3, JOB + CHECKPOINT.pack(2, 5) + b"second", (5, 2, 11))


def server(context):
    context.set_alpn_protocols(["axp-handoff/0.2", "axp-handoff/0.1"])
    generation = 0
    data = bytearray()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(8)
        print(listener.getsockname()[1], flush=True)
        for phase, count in enumerate((2, 4)):
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                with context.wrap_socket(connection, server_side=True) as stream:
                    assert stream.selected_alpn_protocol() == ("axp-handoff/0.1", "axp-handoff/0.2")[phase]
                    claimed = None
                    for _ in range(count):
                        tag, length = read_header(stream)
                        assert ((tag == 1 and length == 16)
                                or (tag == 2 and length == 24)
                                or (tag == 7 and length == 32)
                                or (tag == 3 and 33 <= length <= 32 + MAX_CHUNK))
                        body = read_exact(stream, length)
                        assert body[:16] == JOB
                        reply = 6
                        if tag == 1:
                            reply = 4
                        elif tag in (2, 7):
                            assert claimed is None
                            matches = (struct.unpack("!Q", body[16:])[0] == generation
                                       if tag == 2 else CHECKPOINT.unpack(body[16:]) == (generation, len(data)))
                            if matches:
                                generation += 1
                                claimed = generation
                                reply = 5
                        elif tag == 3:
                            writer, offset = CHECKPOINT.unpack(body[16:32])
                            assert writer == claimed
                            if (writer, offset) == (generation, len(data)):
                                data.extend(body[32:])
                                if phase == 0:
                                    stream.shutdown(socket.SHUT_RDWR)
                                    break
                                reply = 5
                        send(stream, reply, CHECKPOINT.pack(generation, len(data)))
    assert data == b"firstsecond"


if __name__ == "__main__":
    role, path, *args = sys.argv[1:]
    context = tls_context(Path(path), role == "server", "axp-handoff/0.1")
    if role == "server":
        server(context)
    elif role == "client":
        client(context, int(args[0]))
    else:
        raise ValueError(role)
