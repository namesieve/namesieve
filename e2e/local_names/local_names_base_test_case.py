"""Shared steps of the local name scenarios."""

import dns.reversename

from base_test_case import BaseTestCase


class LocalNamesBaseTestCase(BaseTestCase):
    """Shared steps of the local name scenarios."""

    def reverse(self, address: str) -> None:
        """Send a PTR query for an address."""
        self.when_query(dns.reversename.from_address(address).to_text(), "PTR")

    def then_dhcp_count(self, name: str, kind: str, count: int) -> None:
        """Check how often the DHCP server got a query."""
        assert self.dhcp.queries[(name, kind)] == count

    def then_upstream_got_nothing(self) -> None:
        """Check that no query went to the upstream."""
        assert not self.upstream.queries

    def result_values(self) -> list[str]:
        """Return the result labels of the metrics page."""
        return [
            line.split('result="')[1].split('"')[0]
            for line in self.metrics().splitlines()
            if line.startswith("namesieve_queries_total{")
        ]

    def then_reply_is(self, *records: str) -> None:
        """Check all answer records, each as `owner type data`."""
        found = [
            f"{rrset.name} {rrset.rdtype.name} {data.to_text()}"
            for rrset in self.reply.answer
            for data in rrset
        ]
        assert sorted(found) == sorted(records)
