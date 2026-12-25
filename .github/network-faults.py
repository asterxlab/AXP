"""Replay controlled network faults in a fresh Linux network namespace."""

import argparse
from contextlib import contextmanager
import errno
import json
import socket
import subprocess
import time


def command(*args):
    return subprocess.check_output(args, text=True)


@contextmanager
def netem(*settings):
    command("tc", "qdisc", "add", "dev", "lo", "root", "netem", *settings)
    try:
        yield
    finally:
        command("tc", "qdisc", "del", "dev", "lo", "root")


def replay(delay_ms, gap):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        address = receiver.getsockname()

        def send(sequence):
            sender.sendto(bytes([sequence]), address)

        def receive():
            packet = receiver.recv(2)
            assert len(packet) == 1
            return packet[0]

        def expect_silence():
            receiver.settimeout(0.15)
            try:
                packet = receive()
            except TimeoutError:
                return
            finally:
                receiver.settimeout(2)
            raise AssertionError(f"Unexpected packet {packet}")

        send(1)
        baseline = receive()
        with netem("delay", f"{delay_ms}ms"):
            started = time.monotonic()
            send(2)
            delayed = receive()
            elapsed_ms = (time.monotonic() - started) * 1000
            assert elapsed_ms >= delay_ms - 5, elapsed_ms

        with netem("loss", "100%"):
            for seq in (3, 4, 5):
                send(seq)
            expect_silence()
            queue, = [q for q in json.loads(command("tc", "-s", "-j", "qdisc", "show", "dev", "lo"))
                      if q["kind"] == "netem"]
            assert queue["drops"] == 3, queue
        send(6)
        after_loss = receive()

        sent = list(range(10, 10 + 2 * gap))
        with netem("delay", f"{delay_ms}ms", "reorder", "100%", "gap", str(gap)):
            for seq in sent:
                send(seq)
            reordered = [receive() for _ in sent]
        expected = [sent[gap - 1], sent[-1], *sent[:gap - 1], *sent[gap:-1]]
        assert reordered == expected, (expected, reordered)

        command("ip", "link", "set", "lo", "down")
        try:
            try:
                send(100)
            except OSError as error:
                if error.errno not in (errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH):
                    raise
            expect_silence()
        finally:
            command("ip", "link", "set", "lo", "up")
        send(101)
        restored = receive()

    trace = dict(baseline=baseline, delayed=delayed, lost=[3, 4, 5],
                 after_loss=after_loss, reordered=reordered, disconnected=100, restored=restored)
    assert (baseline, delayed, after_loss, restored) == (1, 2, 6, 101), trace
    return trace, round(elapsed_ms, 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delay-ms", type=int, choices=range(100, 501), default=150,
                        metavar="100..500")
    parser.add_argument("--gap", type=int, choices=range(2, 9), default=3, metavar="2..8")
    config = parser.parse_args()
    links = json.loads(command("ip", "-j", "link", "show"))
    if len(links) != 1 or links[0]["ifname"] != "lo" or "UP" in links[0]["flags"]:
        parser.error("expected a fresh namespace with only a down loopback interface")
    command("ip", "link", "set", "lo", "up")
    first, first_delay = replay(config.delay_ms, config.gap)
    second, second_delay = replay(config.delay_ms, config.gap)
    assert first == second, (first, second)
    print(json.dumps(dict(delay_ms=config.delay_ms, gap=config.gap, repeats=2,
                          observed_delay_ms=[first_delay, second_delay], **first)))


if __name__ == "__main__":
    main()
