"""Batch reads from a macOS BPF device using the negotiated kernel buffer size."""
from __future__ import annotations

import os
import select
import struct


# Darwin bpf_hdr has a 32-bit timeval, captured length, wire length and
# variable header length. Records start on four-byte boundaries.
_HEADER = struct.Struct("=IIIIH")
_UINT = struct.Struct("=I")


class BufferedBPF:
    """Keep Scapy's device/filter support and iterate over bursts without recursion."""

    def __init__(self, iface: str, expression: str | None):
        import fcntl
        from scapy.arch.bpf import consts as bpf
        from scapy.arch.bpf.core import attach_filter, get_dev_bpf
        from scapy.config import conf
        from scapy.interfaces import network_name

        name = network_name(iface).encode()
        if not name or len(name) >= 16:
            raise ValueError("Invalid BPF interface name")
        fd, _ = get_dev_bpf()
        self.bpf_fd = fd
        try:
            # BIOCSBLEN must precede BIOCSETIF. The OS may clamp the request.
            fcntl.ioctl(fd, bpf.BIOCSBLEN, _UINT.pack(512 * 1024))
            fcntl.ioctl(fd, bpf.BIOCSETIF, struct.pack("16s16x", name))
            if conf.sniff_promisc:
                fcntl.ioctl(fd, bpf.BIOCPROMISC, 0)
            fcntl.ioctl(fd, bpf.BIOCIMMEDIATE, _UINT.pack(1))
            if conf.except_filter:
                exclude = f"not ({conf.except_filter})"
                expression = f"({expression}) and {exclude}" if expression else exclude
            if expression:
                attach_filter(fd, expression, iface)
            link, = _UINT.unpack(fcntl.ioctl(fd, bpf.BIOCGDLT, bytes(4)))
            self.layer = conf.l2types.num2layer[link]
            self.buffer_size, = _UINT.unpack(fcntl.ioctl(fd, bpf.BIOCGBLEN, bytes(4)))
            if not _HEADER.size <= self.buffer_size <= 512 * 1024:
                raise OSError("Invalid BPF buffer size")
            self._data = bytearray(self.buffer_size)
            self._pos = self._end = 0
            os.set_blocking(fd, False)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def select(sockets, timeout):
        return select.select([sock.bpf_fd for sock in sockets], [], [], timeout)[0]

    def get_stats(self):
        import fcntl
        from scapy.arch.bpf.consts import BIOCGSTATS
        return struct.unpack("=II", fcntl.ioctl(self.bpf_fd, BIOCGSTATS, bytes(8)))

    def buffered_frames(self):
        return self._pos < self._end

    def recv_raw(self):
        if not self.buffered_frames():
            try:
                self._end = os.readv(self.bpf_fd, [self._data])
            except BlockingIOError:
                return None, None, None
            self._pos = 0
        if self._end - self._pos < _HEADER.size:
            raise OSError("Short BPF record")
        sec, usec, length, wire, header = _HEADER.unpack_from(self._data, self._pos)
        start = self._pos + header
        end = start + length
        if header < _HEADER.size or length > wire or end > self._end:
            raise OSError("Invalid BPF record length")
        self._pos = (end + 3) & ~3
        return self.layer, bytes(memoryview(self._data)[start:end]), sec + usec / 1e6

    def close(self):
        if self.bpf_fd >= 0:
            os.close(self.bpf_fd)
            self.bpf_fd = -1
