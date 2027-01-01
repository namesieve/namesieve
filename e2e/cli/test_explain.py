"""Scenarios of the explain command."""

from base_test_case import DEFAULT_CONFIG
from cli.cli_base_test_case import CliBaseTestCase


class TestExplain(CliBaseTestCase):
    """The explain command shows the decision for a domain."""

    def explain(self, domain: str, *args: str) -> None:
        """Run explain with config.toml."""
        self.when_run("explain", domain, "--config", "config.toml", *args)

    def test_explain_blocked(self) -> None:
        """Block a subdomain of an ABP entry.

        Given a block list with ||example.com^
        When the user explains ADS.Example.COM. for an adult client
        Then the result is BLOCKED
        And the reason shows the list and the entry
        """
        self.given_config()
        self.explain("ADS.Example.COM.", "--client", "192.0.2.10")
        self.then_exit_code(0)
        self.then_output_is(
            "domain:  ads.example.com\n"
            "client:  192.0.2.10\n"
            "groups:  adults\n"
            "result:  BLOCKED\n"
            "reply:   null address\n"
            "reason:  block list lists/abp.txt (||example.com^)\n"
        )

    def test_explain_mapped_client(self) -> None:
        """Treat an IPv4-mapped client address as the IPv4 address.

        Given a block list and the group adults for 192.0.2.10
        When the user explains a name for the mapped form of it
        Then the group is adults
        And the result is BLOCKED
        """
        self.given_config()
        self.explain("ads.example.com", "--client", "::ffff:192.0.2.10")
        self.then_output_has("groups:  adults\nresult:  BLOCKED\n")

    def test_explain_two_lists(self) -> None:
        """Show each list that blocks a name.

        Given a name that is in two block lists
        When the user explains the name
        Then there is one reason line for each list
        """
        self.given_file("lists/hosts.txt", "0.0.0.0 ads.example.com\n")
        self.given_config()
        self.explain("ads.example.com")
        self.then_output_has(
            "reason:  block list lists/hosts.txt (ads.example.com)\n"
            "reason:  block list lists/abp.txt (||example.com^)\n"
        )

    def test_explain_with_very_large_lists(self) -> None:
        """Keep the small lists when the large lists fill the index.

        Given two lists of two million names before a small list
        When the user explains a name of the small list
        Then the result is BLOCKED
        And a warning names a large list that is not loaded
        """
        names = "".join(f"n{n}.example.org\n" for n in range(2_000_000))
        lists = ("one.txt", "two.txt", "small.txt")
        for name in lists:
            self.given_file(name, names)
        self.given_file("small.txt", "ads.example.net\n")
        entries = "".join(
            f'[[lists]]\npath = "{name}"\ngroups = ["default"]\n'
            for name in lists
        )
        self.given_config(f"[groups.default]\n{entries}")
        self.explain("ads.example.net")
        self.then_output_has("result:  BLOCKED\n")
        self.then_error_has("not loaded: two.txt (all lists together")

    def test_explain_allowed(self) -> None:
        """Allow a name with an allow regex.

        Given an allow regex for adults
        When the user explains a name that it matches
        Then the result is ALLOWED
        And the reason shows the regex
        """
        self.given_config()
        self.explain("www.ok.example", "--client", "192.0.2.10")
        self.then_exit_code(0)
        self.then_output_has("result:  ALLOWED\n")
        self.then_output_has(r"reason:  allow rule (\.|^)ok\.example$")

    def test_explain_no_match(self) -> None:
        """Do not block a name that nothing matches.

        Given a config with lists and rules
        When the user explains a name that is not in them
        Then the result is NOT BLOCKED
        And the reason is no match
        """
        self.given_config()
        self.explain("other.test")
        self.then_output_has("result:  NOT BLOCKED\nreason:  no match\n")

    def test_explain_without_client(self) -> None:
        """Use the default group without a client.

        Given a config with a default group
        When the user explains a name without a client
        Then the client is not specified
        And the group is default
        """
        self.given_config()
        self.explain("tracker.example")
        self.then_output_has("client:  (not specified)\ngroups:  default\n")
        self.then_output_has("result:  BLOCKED\n")

    def test_explain_mac_client(self) -> None:
        """Find a client by its MAC address.

        Given a client that has a MAC address
        When the user explains a name with that address
        Then the groups are those of the client
        """
        self.given_config(
            DEFAULT_CONFIG.replace("192.0.2.10", "02:00:00:00:00:01")
        )
        self.explain("other.test", "--client", "02-00-00-00-00-01")
        self.then_output_has("groups:  adults\n")

    def test_explain_query_type(self) -> None:
        """Use the query type for a special domain.

        Given the Firefox canary domain
        When the user explains it for an A query and another query
        Then only the A query is blocked
        """
        self.given_config()
        self.explain("use-application-dns.net")
        self.then_output_has("result:  BLOCKED\nreply:   NXDOMAIN\n")
        self.then_output_has("reason:  special domain\n")
        self.explain("use-application-dns.net", "--type", "OTHER")
        self.then_output_has("result:  NOT BLOCKED\n")

    def test_explain_path_relative_to_config(self) -> None:
        """Read a list from the directory of the config.

        Given a config and its list in a subdirectory
        When the user explains a listed name from the parent directory
        Then the result is BLOCKED
        """
        self.given_file("etc/list.txt", "ads.other.test\n")
        self.given_file(
            "etc/config.toml",
            '[groups.default]\n[[lists]]\npath = "list.txt"\n'
            'groups = ["default"]\n',
        )
        self.when_run(
            "explain", "ads.other.test", "--config", "etc/config.toml"
        )
        self.then_output_has("result:  BLOCKED\n")

    def test_explain_url_list(self) -> None:
        """Continue without a list that has a URL.

        Given a list with a URL
        When the user explains a name
        Then a warning names the list
        And the command completes
        """
        self.given_config(
            DEFAULT_CONFIG + "[[lists]]\n"
            'url = "https://lists.example/hosts"\ngroups = ["default"]\n'
        )
        self.explain("other.test")
        self.then_exit_code(0)
        self.then_error_has("list not loaded: https://lists.example/hosts")

    def test_explain_invalid_domain(self) -> None:
        """Reject a text that is not a domain name.

        Given a valid config
        When the user explains a text with a space
        Then the exit code is 1
        """
        self.given_config()
        self.explain("not a name")
        self.then_exit_code(1)
        self.then_error_has("invalid domain name")

    def test_explain_invalid_client(self) -> None:
        """Reject a client that is not an address.

        Given a valid config
        When the user gives a host name as the client
        Then the exit code is 1
        """
        self.given_config()
        self.explain("other.test", "--client", "laptop")
        self.then_exit_code(1)
        self.then_error_has("laptop")

    def test_explain_missing_list_file(self) -> None:
        """Fail when a list file does not exist.

        Given a config with a list path that has no file
        When the user explains a name
        Then the exit code is 1
        And the error shows the path
        """
        self.given_config(
            DEFAULT_CONFIG.replace("lists/abp.txt", "lists/none.txt")
        )
        self.explain("other.test")
        self.then_exit_code(1)
        self.then_error_has("lists/none.txt")

    def test_explain_html_list(self) -> None:
        """Warn about a list that is an HTML page.

        Given a list that contains an HTML error page
        When the user explains a name
        Then a warning names the list
        And the command completes
        """
        self.given_file(
            "lists/html.txt",
            "<!DOCTYPE html>\n<html>\n<head><title>404 Not Found</title>"
            "</head>\n<body>\n<center><h1>404 Not Found</h1></center>\n"
            "<hr><center>nginx/1.22.1</center>\n"
            "<p>See e.g. the docs at www.example.org</p>\n"
            "Server at lists.example Port 443\n</body>\n</html>\n",
        )
        self.given_config(
            DEFAULT_CONFIG.replace("lists/abp.txt", "lists/html.txt")
        )
        self.explain("other.test")
        self.then_exit_code(0)
        self.then_error_has("no usable entries: lists/html.txt")
        self.explain("lists.example")
        self.then_output_has("result:  NOT BLOCKED\n")

    def test_explain_no_data(self) -> None:
        """Show the reply that a client receives.

        Given a name whose reply has no records
        When the user explains it
        Then the reply type is NODATA
        """
        self.given_config()
        self.explain("_dns.resolver.arpa")
        self.then_output_has("result:  BLOCKED\nreply:   NODATA\n")

    def test_explain_reserved_name(self) -> None:
        """Show that the server answers a reserved name itself.

        Given a default config
        When the user explains a name in the onion domain
        Then the output has a local line with the rule
        """
        self.given_config()
        self.explain("x.onion")
        self.then_exit_code(0)
        self.then_output_has("local:   onion (RFC 7686): NXDOMAIN\n")
