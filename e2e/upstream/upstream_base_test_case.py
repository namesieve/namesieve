"""Shared steps of the upstream scenarios."""

import os
from pathlib import Path

import dns.flags
import dns.rdatatype

from base_test_case import BaseTestCase


class UpstreamBaseTestCase(BaseTestCase):
    """Shared steps of the upstream scenarios."""

    def then_authentic(self, expected: bool) -> None:
        """Check the AD flag."""
        assert bool(self.reply.flags & dns.flags.AD) is expected

    def then_signed(self, expected: bool) -> None:
        """Check if the reply has signatures."""
        rrsets = self.reply.answer + self.reply.authority
        found = any(r.rdtype == dns.rdatatype.RRSIG for r in rrsets)
        assert found is expected

    def cpu_time(self) -> float:
        """Return the CPU time of the server in seconds."""
        stat = Path(f"/proc/{self.server.pid}/stat").read_text("ascii")
        fields = stat.rpartition(")")[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def memory(self) -> int:
        """Return the memory of the server in MiB."""
        status = Path(f"/proc/{self.server.pid}/status").read_text("ascii")
        return int(status.split("VmRSS:")[1].split()[0]) // 1024
