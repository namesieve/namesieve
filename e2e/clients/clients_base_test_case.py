"""Shared steps of the client scenarios."""

from base_test_case import BaseTestCase
from stubs.pihole_server import ADULT, make_certificates

KID = "127.0.0.2"
DEVICE = "02:00:00:00:00:09"
ADDRESS = "127.0.0.9"


class ClientsBaseTestCase(BaseTestCase):
    """Shared steps of the client scenarios."""

    def then_reply(self, source: str, name: str, address: str) -> None:
        """Check the address that a client gets."""
        self.when_query(name, source=source)
        self.then_answers_are(address)

    def then_open(self, source: str = KID) -> None:
        """Check that a client gets a name that is not listed."""
        self.then_reply(source, "games.example.test", "192.0.2.81")

    def then_dark(self, source: str = KID) -> None:
        """Check that a client does not get a name that is not listed."""
        self.then_reply(source, "games.example.test", "0.0.0.0")

    def then_group_is(self, group: str, source: str = "127.0.0.2") -> None:
        """Check the group of a client by the reply to a listed name."""
        self.when_query("ads.example.com", source=source)
        address = {"adults": "192.0.2.66", "default": "0.0.0.0"}[group]
        self.then_answers_are(address)

    def given_https(self) -> None:
        """Replace the API by one that has its own certificate."""
        self.pihole.stop()
        make_certificates(self.workdir)
        self.given_pihole(self.workdir)
        self.pihole.lease("127.0.0.2", ADULT)

    def when_device_asks(
        self, name: str, kind: str = "A", tcp: bool = False
    ) -> None:
        """Send a query from the address of the test device."""
        self.when_query(name, kind, source=ADDRESS, tcp=tcp)
