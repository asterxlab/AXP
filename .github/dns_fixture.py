"""Serve fixed DNS test records and log lookups without forwarding them."""

import argparse
import asyncio
import errno
import ipaddress
import json
import re
import struct


HEADER = struct.Struct("!6H")
QUESTION = struct.Struct("!2H")
TCP_LENGTH = struct.Struct("!H")


def wire_name(name):
    labels = name.encode("ascii").split(b".")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def read_question(query):
    id_, flags, questions, _, _, _ = HEADER.unpack_from(query)
    if questions != 1 or flags & 0xF800:
        raise ValueError("expected a standard DNS query with one question")
    offset = HEADER.size
    labels = []
    while length := query[offset]:
        offset += 1
        if length > 63 or offset + length >= len(query) or offset + length > 254 + HEADER.size:
            raise ValueError("invalid DNS label")
        labels.append(query[offset:offset + length].decode("ascii"))
        offset += length
    qtype, qclass = QUESTION.unpack_from(query, offset + 1)
    return id_, flags, ".".join(labels).lower(), qtype, qclass, offset + 1 + QUESTION.size


def record(name, kind, data):
    return name + struct.pack("!HHIH", kind, 1, 0, len(data)) + data


class Fixture:
    def __init__(self, zone, ipv4, ipv6):
        self.zone = zone
        self.addresses = {1: ipv4.packed, 28: ipv6.packed}
        soa = (
            wire_name(f"ns.{zone}")
            + wire_name(f"hostmaster.{zone}")
            + struct.pack("!5I", 1, 0, 0, 0, 0)
        )
        self.authority = record(wire_name(zone), 6, soa)

    def answer(self, query, transport):
        try:
            id_, flags, name, qtype, qclass, question_end = read_question(query)
        except (ValueError, IndexError, struct.error):
            return None

        print(json.dumps({"query": name, "type": qtype, "transport": transport}), flush=True)
        if name == f"timeout.{self.zone}" and qclass == 1:
            return None

        response_flags = 0x8000 | (flags & 0x0100)
        answer = authority = b""
        if qclass != 1 or (name != self.zone and not name.endswith(f".{self.zone}")):
            response_flags |= 5  # REFUSED
        else:
            response_flags |= 0x0400  # Authoritative answer
            if name == f"host.{self.zone}" and qtype in self.addresses:
                answer = record(b"\xc0\x0c", qtype, self.addresses[qtype])
            else:
                authority = self.authority
                if name not in (self.zone, f"host.{self.zone}"):
                    response_flags |= 3  # NXDOMAIN
        header = HEADER.pack(id_, response_flags, 1, bool(answer), bool(authority), 0)
        return header + query[HEADER.size:question_end] + answer + authority


async def serve(host, port, fixture):
    class Datagram(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, query, client):
            answer = fixture.answer(query, "udp")
            if answer is not None:
                self.transport.sendto(answer, client)

    async def stream(reader, writer):
        try:
            while True:
                length, = TCP_LENGTH.unpack(await asyncio.wait_for(reader.readexactly(2), 5))
                query = await asyncio.wait_for(reader.readexactly(length), 5)
                answer = fixture.answer(query, "tcp")
                if answer is not None:
                    writer.write(TCP_LENGTH.pack(len(answer)) + answer)
                    await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    loop = asyncio.get_running_loop()
    attempts = 1 if port else 8
    address_in_use = {errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", errno.EADDRINUSE)}
    for attempt in range(attempts):
        async with await asyncio.start_server(stream, host, port) as server:
            bound_port = server.sockets[0].getsockname()[1]
            try:
                udp, _ = await loop.create_datagram_endpoint(Datagram, local_addr=(host, bound_port))
            except OSError as error:
                # TCP and UDP have separate port spaces. An automatically
                # allocated TCP port may already be occupied on UDP.
                if attempt + 1 == attempts or error.errno not in address_in_use:
                    raise
                continue
            try:
                print(json.dumps({"listen": host, "port": bound_port}), flush=True)
                await server.serve_forever()
            finally:
                udp.close()
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", type=ipaddress.IPv4Address, default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--zone", default="axp.test")
    parser.add_argument("--ipv4", type=ipaddress.IPv4Address, default="192.0.2.53")
    parser.add_argument("--ipv6", type=ipaddress.IPv6Address, default="2001:db8::53")
    args = parser.parse_args()
    zone = args.zone.rstrip(".").lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(zone) > 242 or not re.fullmatch(rf"(?:{label}\.)+test", zone):
        parser.error("--zone must be a DNS name under .test")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.listen.is_unspecified or args.listen.is_multicast:
        parser.error("--listen must identify a specific interface address")
    asyncio.run(serve(str(args.listen), args.port, Fixture(zone, args.ipv4, args.ipv6)))


if __name__ == "__main__":
    main()
