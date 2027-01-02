# End-to-end test scenarios

`build_docs.py` writes this file from the test docstrings. Do not edit it.

## cli

### TestCheck

The check command validates a config file.

#### Accept a valid config.

- Given a valid config
- When the user checks it
- Then the output shows the counts

#### Report all errors of a config.

- Given a config with an unknown group and a bad client
- When the user checks it
- Then the exit code is 1
- And each error is on its own line

#### Warn about a list that the network can change.

- Given a list with https and a list with http
- When the user checks the config
- Then the config is valid
- And only the http list gets a warning

#### Name an unknown key.

- Given a config with a wrong key
- When the user checks it
- Then the exit code is 1
- And the error names the key

#### Fail when the config does not exist.

- Given no config file
- When the user checks it
- Then the exit code is 1
- And the error shows the path

#### Use exit code 1 for a wrong command line.

- Given no command
- When the user gives an unknown command
- Then the exit code is 1

#### Mark a build that is not a release.

- Given a binary that is not from the release script
- When the user asks for the version
- Then the version ends with -dev

#### Show the commit and the build time.

- Given a binary from a git work tree
- When the user asks for the build information
- Then the output shows the commit
- And the build time in UTC

#### Warn about a subnet that has host bits.

- Given a client subnet such as 192.0.2.1/24
- When the user checks the config
- Then a warning shows the given text and the subnet that applies
- And the config is valid

#### Name both texts of a duplicate client.

- Given two subnets that differ only in host bits
- When the user checks the config
- Then the error shows both given texts

### TestCompare

`compare` finds where the decisions differ from a Pi-hole.

#### Report no difference for equal configurations.

- Given a Pi-hole with the same lists, rules and clients
- When the user compares the decisions for some names
- Then the command reports no difference

#### Report a name with a different decision.

- Given a Pi-hole that blocks a name for one group only
- When namesieve allows that name
- Then the command names the group and both decisions
- And the exit code is not zero

#### Apply the allow entries of Pi-hole first.

- Given a Pi-hole that allows a blocked name
- When namesieve blocks that name
- Then the command reports the difference

#### Ignore the entries that Pi-hole does not apply.

- Given a disabled entry and an entry of a disabled group
- When the user compares the decisions
- Then these entries block nothing

#### Report a client that gets different groups.

- Given a Pi-hole that puts a client in other groups
- And a client that only Pi-hole knows
- When the user compares the configurations
- Then the command names each client and both sets of groups

#### Compare each set of groups that a client has.

- Given a client that is in two groups
- When the user compares the decisions
- Then the command also compares the two groups together

#### Count the names that have no comparison.

- Given a name that is not valid and a special domain
- When the user compares the decisions
- Then the command counts them as skipped

#### Log in to a Pi-hole with a password.

- Given a Pi-hole that needs a password
- When the user gives a password file
- Then the command reads the Pi-hole

#### Warn when the password goes over http.

- Given a Pi-hole with an http URL that needs a password
- When the user gives a password file
- Then a warning says that the password goes as clear text

#### Do not warn without a password.

- Given a Pi-hole with an http URL that needs no password
- When the user compares with no password file
- Then there is no warning

#### Stop if Pi-hole does not answer.

- Given a Pi-hole that replies with an error
- When the user compares the decisions
- Then the command reports the failed request
- And it reports no result

#### Apply an exact deny entry before an allow list, as Pi-hole does.

- Given a name in an exact deny entry and in an allow list
- When namesieve blocks that name also
- Then the command reports no difference
- And a regex deny entry does not have this priority

#### Compare a group that has capital letters in the config.

- Given a config group whose name differs only in case
- When Pi-hole blocks a name for that group only
- Then the command reports the difference

#### Do not pass a group that has no comparison.

- Given a config group that Pi-hole does not have
- When the user compares the decisions
- Then the command reports the group as a difference

#### Compare the two ends of each subnet.

- Given a subnet that is smaller in Pi-hole than in the config
- When the user compares the configurations
- Then the command reports the subnet

#### Give no group to an unknown client if the default group is off.

- Given a Pi-hole with a disabled default group
- And a client that only the config knows
- When the user compares the configurations
- Then the command reports no Pi-hole group for that client

#### Keep control characters of the API away from the terminal.

- Given a client and a group of Pi-hole with control characters
- When the user compares the decisions
- Then the output has the names without these characters

### TestExplain

The explain command shows the decision for a domain.

#### Block a subdomain of an ABP entry.

- Given a block list with ||example.com^
- When the user explains ADS.Example.COM. for an adult client
- Then the result is BLOCKED
- And the reason shows the list and the entry

#### Treat an IPv4-mapped client address as the IPv4 address.

- Given a block list and the group adults for 192.0.2.10
- When the user explains a name for the mapped form of it
- Then the group is adults
- And the result is BLOCKED

#### Show each list that blocks a name.

- Given a name that is in two block lists
- When the user explains the name
- Then there is one reason line for each list

#### Keep the small lists when the large lists fill the index.

- Given two lists of two million names before a small list
- When the user explains a name of the small list
- Then the result is BLOCKED
- And a warning names a large list that is not loaded

#### Allow a name with an allow regex.

- Given an allow regex for adults
- When the user explains a name that it matches
- Then the result is ALLOWED
- And the reason shows the regex

#### Do not block a name that nothing matches.

- Given a config with lists and rules
- When the user explains a name that is not in them
- Then the result is NOT BLOCKED
- And the reason is no match

#### Use the default group without a client.

- Given a config with a default group
- When the user explains a name without a client
- Then the client is not specified
- And the group is default

#### Find a client by its MAC address.

- Given a client that has a MAC address
- When the user explains a name with that address
- Then the groups are those of the client

#### Use the query type for a special domain.

- Given the Firefox canary domain
- When the user explains it for an A query and another query
- Then only the A query is blocked

#### Read a list from the directory of the config.

- Given a config and its list in a subdirectory
- When the user explains a listed name from the parent directory
- Then the result is BLOCKED

#### Continue without a list that has a URL.

- Given a list with a URL
- When the user explains a name
- Then a warning names the list
- And the command completes

#### Reject a text that is not a domain name.

- Given a valid config
- When the user explains a text with a space
- Then the exit code is 1

#### Reject a client that is not an address.

- Given a valid config
- When the user gives a host name as the client
- Then the exit code is 1

#### Fail when a list file does not exist.

- Given a config with a list path that has no file
- When the user explains a name
- Then the exit code is 1
- And the error shows the path

#### Warn about a list that is an HTML page.

- Given a list that contains an HTML error page
- When the user explains a name
- Then a warning names the list
- And the command completes

#### Show the reply that a client receives.

- Given a name whose reply has no records
- When the user explains it
- Then the reply type is NODATA

#### Show that the server answers a reserved name itself.

- Given a default config
- When the user explains a name in the onion domain
- Then the output has a local line with the rule

## clients

### TestLeases

The lease of a client selects its groups.

#### Find the group of a client by its lease.

- Given a lease for the MAC address of a configured client
- When the client asks for a listed name
- Then it gets the reply of its group
- And a client without a lease gets the default group

#### Find the group of a client by its static reservation.

- Given a reservation and no lease
- When the client asks for a listed name
- Then it gets the reply of its group

#### Prefer an active lease.

- Given a reservation and a lease of another device for one address
- When a client asks from the address
- Then the lease selects the group

#### Read the leases again for an unknown client.

- Given a lease that starts after the server
- When the client sends a query
- Then the server reads the leases before the next interval

#### Read the leases at each interval.

- Given a client with a lease
- When the lease ends
- Then the client gets the default group

#### Keep the last leases.

- Given leases that were read before
- When the server starts again and the API fails
- Then it uses the copy

#### Log in to an API with a password.

- Given an API that needs a password
- When the server reads the leases
- Then it uses the password file

#### Answer the names of the devices.

- Given a lease with a host name
- When a client asks for the name or the address
- Then the reply comes from the lease

#### Do not let a device hide the keys of a top level domain.

- Given a device that calls itself com
- When a client asks for the DS records of com
- Then the reply comes from the upstream
- And other types of the name do not go to the upstream

#### Do not let a device take a name of a wildcard.

- Given a wildcard record and a device that calls itself vault
- When a client asks for vault
- Then the reply comes from the wildcard
- And the server writes a warning
- And a reservation still has priority over the wildcard

#### Do not let a device take the name of a reservation.

- Given a reservation with a name, with or without an address
- When another device has a lease with the same name
- Then the name has only the address of the reserved device

#### Keep the name of a reserved device that also uses DHCPv6.

- Given a reservation with an IPv4 and an IPv6 address
- And a lease for each, where the IPv6 lease has no MAC address
- When a client asks for the addresses and the name
- Then the replies are for the reserved device

#### Do not let a device take the name of a record.

- Given two records for the names vault and nas in the local domain
- When another device calls itself vault
- And the device with the address of the second record is nas
- Then the short name vault has no address of the device
- And the short name nas has the address of its device

#### Write the copy only for a change.

- Given leases that were saved
- When only the end time of a lease changes
- Then the server does not write the copy again

#### Read leases over HTTPS from an API with its own certificate.

- Given an API with a certificate of its own CA
- And a config that trusts this CA
- When the client of a lease asks for a listed name
- Then it gets the reply of its group

#### Do not read leases from a certificate that is not trusted.

- Given an API with a certificate of its own CA
- And a config without this CA
- When the server starts
- Then a warning shows that it cannot read leases

#### Wait before the next login after a failed login.

- Given a password file with a wrong password
- When the server reads the leases each second
- Then it does not log in at each read

#### Warn when the password goes over the network as clear text.

- Given an `http` lease URL and a password file
- When the user checks the config
- Then a warning tells to use HTTPS

#### Keep the known devices when a reply is too large.

- Given a lease of a configured client
- When the API sends more devices than the limit, without this client
- Then a warning shows the limit
- And the client keeps its group

### TestLightsOut

A group in lights out gets only its allowed names.

#### Block all names but the allowed ones.

- Given a group in lights out with one allow rule
- When a client of the group sends queries
- Then only the allowed name and local records have an address
- And other clients are not affected

#### Use the strictest group.

- Given a client in a group with lights out and in a group without it
- When it asks for a name that is not allowed
- Then the name is blocked

#### Switch a running server.

- Given a running server without lights out
- When lights out is enabled and then disabled for a group
- Then the replies change at once

#### Keep the switch after a restart.

- Given a group that the command switched
- When the server starts again
- Then the switch has priority over the config

#### Explain a blocked name.

- Given a group that the command switched to lights out
- When the user asks about a name for a client of the group
- Then the reason is lights out

#### Refuse a group that does not exist.

- Given a running server
- When lights out is enabled for an unknown group
- Then the command fails with the name

#### Fail without a running server.

- Given no server
- When lights out is enabled
- Then the command says that serve does not run

#### Keep DNS up when the saved switches are damaged.

- Given a switch file that is not valid
- When the server starts
- Then it logs a warning
- And the config decides

#### Keep the switches of an older version after an update.

- Given a switch file from before the sync between two instances
- When the server starts
- Then the switch has priority over the config

#### Do not print control characters of the server.

- Given a server that sends control characters in its replies
- When root runs the lights out command
- Then the output of the command has no control character

### TestNeighbors

The neighbor table gives the MAC address of an IPv6 client.

#### Find the group of an IPv6 client by the neighbor table.

- Given a configured device and another device in the table
- When each one asks for a listed name from its IPv6 address
- Then only the configured device gets the reply of its group
- And the explain command finds the same group

#### Find a device that changes its IPv6 address.

- Given a server that read the table
- When a configured device gets a new address
- Then the device gets the reply of its group

#### Read the leases early for a device that only the table has.

- Given a device in the neighbor table and a lease that starts later
- When the device sends a query from its IPv6 address
- Then the server reads the leases before the next interval

### TestTrial

A test device gets the policy of its tier.

#### Use the server from one test device.

- Given a server with two tiers, lists, rules and local records
- And a lease that gives the test device its tier
- When the device uses the names of a normal day
- Then each reply follows the policy of its tier
- And the lights out switch of the tier applies to the device

## lists

### TestDownload

The server downloads the lists and keeps a copy.

#### Download a list and use it.

- Given a list at a URL
- When the server starts
- Then it blocks the names of the list

#### Use the last copy when the list server fails.

- Given a list that was downloaded before
- When the server starts and the download fails
- Then it blocks the names of the copy

#### Load a changed list at the next interval.

- Given a running server with an interval of one second
- When the list gets a new name
- Then the server blocks it

#### Do not replace a copy with a web page.

- Given a list that was downloaded before
- When the URL returns a web page
- Then the server keeps the copy

#### Try again after a failed first download.

- Given a list server that fails
- When the list server works again
- Then the server blocks the names of the list

#### Answer queries during a download.

- Given a list server that is slow
- When the server starts
- Then it answers when the start wait ends

#### Explain with a downloaded list.

- Given a list that the server downloaded
- When the user asks about a listed name
- Then the answer is that it is blocked

#### Block from the first query on a new host.

- Given a list that was never downloaded
- When the server starts to listen
- Then it blocks the names of the list

#### Try a list without a copy again soon.

- Given a failed first download and an interval of one hour
- When the list server works again
- Then the list is loaded after some seconds

#### Keep a copy when the new list is much smaller.

- Given a list with 200 names
- When the URL returns less than half of them
- Then the server keeps the copy and writes a warning

#### Accept a much smaller list when the copy is old.

- Given a copy of 200 names that is more than 7 days old
- When the URL returns less than half of them
- Then the server uses the new list

#### Do not use a list that is too large.

- Given a list that was downloaded before
- When the URL returns more than two million names
- Then the server keeps the copy and writes a warning
- And it blocks the names of the copy also after a restart

#### Start with a copy that is too large.

- Given a copy with more than two million names
- When the server starts and the download fails
- Then it writes a warning and answers queries

#### Keep a copy when the new list is much larger.

- Given a list with 200 names
- When the URL returns more than 100000 names
- Then the server keeps the copy and writes a warning

#### Do not stop when a reload comes during the start.

- Given a server that waits for the first download of a list
- When it gets SIGHUP
- Then it starts, reads the config again and blocks the names

### TestListNames

The user, the password and the query of a list URL are not shown.

#### Show the URL of a list without its secrets.

- Given a list whose URL has a user, a password and a token
- When the server blocks a name of the list
- Then the metrics, the logs and explain show the URL
- And they do not show the user, the password or the token

#### Show no secret after a failed download.

- Given a list with secrets in its URL, and a server that fails
- When namesieve tries to download the list
- Then the warning has the URL without the secrets

#### Show no secret after a bad redirect.

- Given a server whose reply is a redirect that is not valid
- When namesieve tries to download the list
- Then the warning does not show the location of the redirect

#### Tell apart two lists that differ only in the query.

- Given two lists that differ only in the query of the URL
- When the server loads them
- Then each has the number of the list in its name

#### Use the name that the config gives.

- Given a list with a name and with a secret in the path
- When the server blocks a name of the list
- Then the metrics show only the name

#### Show no part of a URL that is not clear.

- Given a user or a password that is not percent-encoded
- When the server tries to download the list
- Then the logs and the metrics show only the number of the list

#### Show no secret in a config error.

- Given a config with an error in the line of a URL
- When the user checks the config
- Then the error does not show the secrets

## local_names

### TestForwards

The DHCP server answers the LAN names and the private PTR queries.

#### Send a name of a forwarded domain to the DHCP server.

- Given a forward for home.example
- When a client asks for a name that no record has
- Then the reply has the private address from the DHCP server
- And the upstream got no query

#### Send the name to a DHCP server as it is.

- Given a DHCP server that has only UDP and answers in lower case
- When a client asks for a name of a forward
- Then the reply has the address, and the server got one query
- And the name had no random case

#### Add the local domain to a name without a dot.

- Given a forward for the local domain
- When a client asks for the name cam
- Then the DHCP server gets the name with the local domain
- And the reply has the name of the query

#### Keep an unknown name away from the upstream.

- Given a forward for home.example
- When a client asks for a name that the DHCP server does not know
- Then the reply is NXDOMAIN from the DHCP server
- And the upstream got no query

#### Send the PTR query of a forwarded network to the DHCP server.

- Given a forward with the network 198.51.100.64/26
- When a client asks for an address in the network and one outside it
- Then the DHCP server answers the first one
- And the second one is NXDOMAIN without a query to a server

#### Answer from a local record before the forward.

- Given a local record that the DHCP server also has
- When a client asks for the name and for the PTR record of its address
- Then the reply is from the record
- And the DHCP server got no query

#### Keep a name that the lease rules refuse from the DHCP server.

- Given a DHCP server that has wpad and a name that a record keeps
- When a client asks for wpad and for the other name
- Then wpad is NXDOMAIN
- And the name of the record has no data
- And the DHCP server got no query

#### Keep the name of a reservation from a guest.

- Given a reservation with a name and no address, and a guest lease
- And the guest uses the name, and the DHCP server has it
- When a client asks for the name and for the PTR record of the guest
- Then each reply is NXDOMAIN
- And the DHCP server got no query

#### Apply a block decision before the forward.

- Given a deny rule for a name that the DHCP server has
- When a client asks for the name
- Then the reply has the null address
- And the DHCP server got no query

#### Reply NXDOMAIN when the DHCP server is down.

- Given a DHCP server that is stopped
- When a client asks for a LAN name
- Then the reply is NXDOMAIN, as without a forward
- And the upstream got no query
- And the metrics count a LAN failure, not a failed upstream

#### Do not make clients wait for a DHCP server that is silent.

- Given a DHCP server that does not reply
- When a client asks for 20 LAN names
- Then each reply is NXDOMAIN
- And all replies together take less than 4 seconds
- And only the first name went to the DHCP server
- And the server gets queries again after the pause

#### Continue to ask a DHCP server that is silent for one name.

- Given a DHCP server that does not reply for one name
- When a client asks for this name and then for a different one
- Then the first reply is NXDOMAIN
- And the second one has the address from the DHCP server

#### Ask again after a lost packet, also after many unknown names.

- Given a DHCP server that replied NXDOMAIN for 40 names
- When the first packet of the next name gets lost
- Then the reply has the address from the DHCP server

#### Continue to ask a DHCP server that has an error for one name.

- Given a DHCP server that replies FORMERR for one name
- When a client asks for this name and then for a different one
- Then the first reply is NXDOMAIN
- And the second one has the address from the DHCP server

#### Count the answers of the DHCP server with their own result.

- Given a forward
- When a client asks for the same LAN name two times
- Then the metrics have one lan result and one lan_cached result

#### Follow the TTL of the DHCP server and never use an old answer.

- Given a DHCP server with a TTL of 1 second
- When the address changes and the TTL ends
- Then the next query gets the new address

#### Ask again over TCP after a truncated UDP reply.

- Given a DHCP server that truncates each UDP reply
- When a client asks for a LAN name
- Then the reply has the answer

#### Add a forward on SIGHUP.

- Given a running server without forwards
- When the config gets a forward and the server gets SIGHUP
- Then a LAN name has an address

#### Reject a DHCP server that is the address of this server.

- Given a forward to an address of dns.listen
- When the user checks the config
- Then the exit code is 1
- And the error names dns.listen

#### Show the forward of a name.

- Given a forward for home.example
- When the user explains a name of the domain
- Then the output has the DHCP server

#### Show the forward of a name without a dot.

- Given a forward for the local domain
- When the user explains a name without a dot
- Then the output has the DHCP server

#### Resolve the name of a reservation while the device is online.

- Given a reservation with a name and an address
- And the device has a lease
- When a client asks for the name
- Then the reply has the address of the device
- And the DHCP server got no query

### TestLocal

Local records and local names.

#### Name the address of a local record.

- Given two local records with one address
- When a client asks for the PTR record of the address
- Then the reply is the name of the first record

#### Add the local domain to a short record.

- Given a local record without a dot
- When a client asks for the name with the local domain
- Then the reply has the address of the record
- And the PTR record has the long name

#### Keep an unknown name of the local domain at home.

- Given a local domain
- When a client asks for a name of it without a record
- Then the reply is NXDOMAIN
- And the upstream gets no query

#### Send a name with a dot inside a label to the upstream.

- Given a local domain
- When a client asks for a name with a dot inside a label
- Then the name is not in the local domain
- And the upstream answers it

#### Keep a name without a dot at home.

- Given an upstream that knows a name without a dot
- When a client asks for its address
- Then the reply is NXDOMAIN
- And the upstream gets no query

#### Answer the name of the local host.

- Given a server with no record for localhost
- When a client asks for localhost
- Then the reply has the loopback address

### TestPiholeRecords

The names of the home come from the local DNS records of Pi-hole.

#### Answer the names of `dns.hosts`.

- Given Pi-hole records with a short and a full name
- When a client asks for the names and for an address
- Then it gets the addresses and the name
- And a short name also has the local domain
- And a type without data gets no answer

#### Follow the names of `dns.cnameRecords`.

- Given Pi-hole records with a local target and an outside target
- When a client asks for the names
- Then it gets the addresses of the targets

#### Stop at a CNAME loop between the config and Pi-hole.

- Given a CNAME record in the config and one in Pi-hole that make a loop
- When a client asks for one of the names
- Then it gets SERVFAIL
- And the server still answers

#### Use the order config, Pi-hole record, reservation, lease.

- Given a name in more than one source
- When a client asks for the name
- Then the first source of the order answers
- And a wildcard of the config does not replace a Pi-hole record

#### Do not take a name of a domain that the config does not list.

- Given Pi-hole records in three domains
- When the config lists only one of them
- Then the name in this domain and the local name answer
- And the other name goes to the upstream, with a warning

#### Read the records again at each interval.

- Given a Pi-hole record
- When the administrator replaces it
- Then the new name answers and the old one does not

#### Keep the names when Pi-hole fails, also after a restart.

- Given a server that read the records
- When Pi-hole fails and the server starts again
- Then the name still answers

#### Keep the names when the reply of Pi-hole is not valid.

- Given a server that read the records
- When Pi-hole sends a reply without the lists of names
- Then the server writes a warning
- And the name still answers

#### Take the other address of a name from DHCP.

- Given a Pi-hole record with only an IPv6 address
- And a reservation with the same name and an IPv4 address
- When a client asks for the two types
- Then it gets the two addresses

#### Do not read the records when they are off.

- Given a Pi-hole record
- When the config has `records = false`
- Then the name has no answer
- And the server keeps no copy of the records

#### Show the records that Pi-hole answers in a different way.

- Given a Pi-hole record with a different value in the config
- And one in a domain that the config does not list
- When the user compares with Pi-hole
- Then the output shows the two differences

### TestRecords

Local records of the types that the config can have.

#### Follow local CNAME records to an address.

- Given a CNAME record to another CNAME record to an address
- When a client asks for the address
- Then the reply has both CNAME records and the address

#### Resolve the target of a CNAME record at the upstream.

- Given a CNAME record to a name of the internet
- When a client asks for the address
- Then the reply has the CNAME record and the upstream address
- And a block list does not apply to the target

#### Answer all names below a wildcard record.

- Given wildcard records and one record for a name below them
- When clients ask for names below the domain
- Then the exact record wins, then the nearest wildcard
- And the domain itself has no record

#### Answer TXT and SRV records.

- Given two TXT records and one SRV record
- When a client asks for them
- Then the reply has each record
- And another type of the name has no data

#### Answer records that the config gives in zone file form.

- Given MX, CAA, HTTPS, SVCB, TLSA and SSHFP records
- When a client asks for one of them
- Then the reply has that record
- And the address of the name has no data, not an error

#### Accept the parameters of an HTTPS record in any order.

- Given an HTTPS record with the port before the protocol
- When a client asks for it
- Then the reply has both parameters

#### Split a long TXT value into strings.

- Given a TXT value of 300 characters
- When a client asks for it
- Then the record has two strings with the full value

#### Reject records that cannot work.

- Given records with a mistake
- When the user checks the config
- Then the error tells what is wrong

#### Report the upstream part of a CNAME reply as an upstream reply.

- Given a CNAME record to a name of the internet
- When a client asks for the address
- Then the reply is not authoritative
- And the query log shows that the query went upstream

#### Keep the other types of a name that has only TXT records.

- Given a TXT record for a name of the internet and one at home
- When a client asks for the address of each name
- Then the upstream answers the internet name
- And the home name has no data, not an error

### TestZoneSigning

The answers for the local domain have signatures.

#### Sign each local record.

- Given a server with a zone key
- When clients ask for local records with the DO flag
- Then each record set has a valid signature

#### Sign a record that comes from Pi-hole.

- Given a server with a zone key and a Pi-hole record
- When a client asks for the name with the DO flag
- Then the address has a valid signature
- And a type without data has a signed proof

#### Prove that a name or a type does not exist.

- Given a server with a zone key
- When clients ask for data that does not exist
- Then a signed record lists the types of the name
- And a name without records has the NXNAME type

#### Do not change the reply of a client without DNSSEC.

- Given a server with a zone key
- When a client asks without the DO flag
- Then the reply has no DNSSEC records
- And a name that does not exist gives NXDOMAIN

#### Do not sign a record outside the local domain.

- Given a record of another domain
- When a client asks for it with the DO flag
- Then the reply has no signature

#### Sign only the records of the config.

- Given an upstream that gives a false address for a local name
- When a client asks for a name that leads there
- Then the false address has no signature

#### Do not deny a type that the zone has.

- Given a server with a zone key
- When a client asks for NSEC, ANY or RRSIG of a local name
- Then no signed proof says that the answer is absent

#### Do not say that an existing name is absent.

- Given a server with a zone key
- When a client asks without DO for the apex or a name above a record
- Then the code is NOERROR
- And the apex has no DS record, without a proof of this key

#### Use a signature again.

- Given a server that signed a record
- When a client asks for the record again
- Then the signature is the same

#### Use a proof for a name in upper case and in lower case.

- Given a server that signed a proof for a name with some upper case
- When a client asks for the same name in lower case
- Then each proof has a valid signature

#### Limit the new signatures for UDP queries.

- Given a client that asks for 900 names that do not exist at once
- When the server cannot sign all of them in time
- Then some replies are truncated and have no records
- And a client gets a signed proof over TCP
- And a record that was signed before still has an answer over UDP

#### Keep the key and print the trust anchor again.

- Given a key file
- When the user runs the command again
- Then the output is the same
- And only the owner can read the file

#### Reject a zone key that is absent.

- Given a config with a key file that does not exist
- When the user checks the config
- Then the error names the file

#### Reject a zone key without a zone.

- Given a zone key and no local domain
- When the user checks the config
- Then the error tells what is wrong

### TestValidator

A second namesieve validates the zone with the printed anchor.

#### Get an answer that a validator accepts.

- Given a server that validates with the trust anchor of the zone
- When a client asks it for local data or for absent data
- Then the answer is authentic

## operations

### TestFileModes

Other local users cannot read the devices of the home.

#### Make files that only the user of the server can read.

- Given the umask 022
- When the server saves a list, the leases and a switch
- Then the directory has the mode 0700
- And each file has the mode 0600

#### Correct the files of an older version.

- Given copies that each local user can read
- When the server starts
- Then only the user of the server can read the copies
- And a file of the user in the same directory does not change

#### Warn about a secret that each local user can read.

- Given a password file with a mode
- When the server starts
- Then it writes a warning only if each local user can read the file

### TestMetrics

The server counts and logs its queries.

#### Count queries by client, type and result.

- Given a running server
- When a client sends queries
- Then the metrics page counts each result
- And it has no domain name

#### Count the blocked queries of each client.

- Given a running server
- When two clients ask and one of them asks for a blocked name
- Then the metrics page has the blocked queries of each client

#### Count queries by protocol and IP version.

- Given a running server
- When a client asks over UDP and over TCP
- Then the metrics page counts each protocol

#### Show the names of the clients.

- Given a client with a lease and a client without one
- When both send a query
- Then the metrics page has the name of the first client
- And the address of the second client as its name

#### Show the version and the start time.

- Given a running server
- When the metrics page is read
- Then it has the version, the commit and the start time

#### Count the hits that had expired.

- Given an answer in the cache
- When a client asks before and after it expires
- Then the metrics count two hits and one expired hit

#### Show the state of lists, leases and reloads.

- Given a list with a URL and a lease source
- When the server has read both and a reload fails
- Then the metrics page shows their state

#### Log each query as JSON.

- Given a running server
- When a client asks for a blocked name
- Then standard output has one JSON line with the reason

#### Write the log lines that wait at a stop.

- Given a server that has answered a query
- When it gets SIGTERM at once
- Then the query is in the log

#### Turn the query log off.

- Given a config without the query log
- When a client asks for a name
- Then standard output has no line

#### Keep the dashboard and the metrics the same.

- Given the Grafana dashboard of the repository
- When the server has answered queries
- Then each metric of the dashboard is on the metrics page

### TestPeer

Two instances have the same switches and see their differences.

#### Copy each change of lights out to the peer.

- Given two instances that are peers
- When the administrator changes a group on the first one
- Then the second one has the change
- And a change on the second one goes back to the first one
- And no change waits for the interval

#### Send a change to a peer that was down.

- Given two instances, and the second one stops
- When the administrator changes a group on the first one
- Then the first one answers DNS queries and reports the problem
- And the second one gets the change after its start
- And it keeps the change after a start without the first one

#### End in one state after changes on both sides.

- Given two instances that do not run at the same time
- When the administrator changes the same group on the two
- And other groups on each of them
- Then the two have the same state, with the newest change

#### Refuse a peer that has a different certificate.

- Given a second instance with a certificate that the first one does
- not know
- When the administrator changes a group on each of them
- Then no instance takes the change of the other
- And the first one reports the problem

#### Report a different config and a different list.

- Given two instances with different rules and lists
- When they compare their state
- Then the log and the metrics show the differences
- And the log shows when the difference ends

#### Answer DNS queries while the peer is slow.

- Given a program at the address of the peer that sends no answer
- When a client asks for a name
- Then the reply comes at once
- And the server stops the call after some seconds

#### Stay in operation after data that is not from a peer.

- Given two instances
- When another program sends data to the port of the peer
- Then it gets no data of the home
- And the sync still works

#### Tell the updater the state of the peer.

- Given two instances
- When the updater asks the first one
- Then it gets the version, the uptime and the pin of the second one
- And the metrics show that the pins are different

#### Check the files of the peer section.

- Given a config whose certificate of the peer is missing
- When the user checks the config
- Then the check shows the file

#### Show in the metrics that the sync does not work.

- Given an instance without the certificate of its peer
- When it starts
- Then it answers DNS queries
- And the metrics show that the peer is down

#### Answer the updater of the peer host and take nothing from it.

- Given one instance
- When a client with the key of the peer sends a probe with a switch
- Then it gets the state of the instance
- And the instance does not take the switch
- And a normal message with the same switch is taken

### TestUnits

The updater has the protections of the server, where it can.

#### Give the updater each protection that the server has.

- Given the units of the server and of the updater
- When we compare their protections
- Then the updater has each one that the server has
- And the updater filters system calls and hides other processes

### TestUpdate

A host installs a new release, and goes back if it is not healthy.

#### Install a new release.

- Given a host with an older version
- When the updater runs
- Then the server runs the new version
- And only the API gets the token
- And a second run changes nothing

#### Go back to the old version.

- Given a release that does not start, or does not block
- When the updater runs
- Then the old version runs again, and the updater reports an error
- And the next run does not try the bad version
- And a newer release is installed

#### Go back from a release that crashes one time.

- Given a release that starts, then crashes and starts again
- When the updater runs
- Then the old version runs again, and the updater reports an error

#### Refuse a release with a file that changed after the signature.

- Given a new release
- When one of its files is not the signed one
- Then the updater reports an error
- And nothing changes

#### Refuse the signed files of an old release.

- Given a release that has the files of an older one
- When the updater runs
- Then the updater reports an error
- And nothing changes

#### Test the config before the restart.

- Given a release that does not accept the config
- When the updater runs
- Then the updater reports an error
- And nothing changes

#### Do not update a server that has a problem.

- Given a server that gets no address for the allowed name
- When the updater runs
- Then the updater reports an error
- And nothing changes

#### Install a release from a local directory.

- Given a config with a directory for the files of a release
- When the updater runs before the delivery
- Then nothing changes
- And after the delivery, the server runs the new version
- And the updater does not ask GitHub

#### Refuse a local release that changed after the signature.

- Given a delivery with a file that is not the signed one
- When the updater runs
- Then the updater reports an error
- And nothing changes

#### Do not follow a link or wait for a pipe in the local directory.

- Given a delivery whose list of checksums is a symbolic link or a pipe
- When the updater runs
- Then the updater reports an error
- And nothing changes

#### Install only the version of the first instance.

- Given the second of two instances with a local release
- When the first instance has a different new version
- Then nothing changes
- And the update comes when the first one has the version

#### Install an older version only for a pin.

- Given a latest release that is older than the program
- When the updater runs
- Then nothing changes
- And with a pin on this version, the updater installs it
- And it stays, also when there is a newer release

#### Update the first instance when the two are the same.

- Given the first of two instances and a new release
- When the peer has an older version, or started a short time ago
- Then nothing changes
- And the age of the last good run in the metrics continues
- And the update comes when the peer runs the same version

#### Update the second instance to the version of the first one.

- Given the second of two instances, and two new releases
- When the first instance has the same version, an older one, or a new
- one for a short time
- Then nothing changes
- And after one day, the second one gets the version of the first one

#### Update the first instance when the second one is newer.

- Given the first of two instances and a new release
- When an operator installed this release on the second instance
- Then the first one also installs it

#### Take the first instance back with a pin.

- Given the first of two instances, with a newer version than its peer
- When the pin names the older version
- Then the updater installs it

#### Wait while only one of the two instances has a pin.

- Given one of two instances, whose peer has a different pin
- When the updater runs
- Then nothing changes
- And the age of the last good run in the metrics continues

#### Ask for the peer again before the restart.

- Given one of two instances and a new release
- When the peer stops during the download
- Then nothing changes

#### Take the state of the peer from the peer, not from the server.

- Given the second of two instances, and a peer with a new version
- And the peer runs it for a short time, but the socket tells a long time
- When the updater runs
- Then it waits, and asks the peer with a probe

#### Do not print control characters of the peer.

- Given a peer that sends a version with a control character
- When the updater runs
- Then it reports an error without this character

#### Show the DNS error of a health check.

- Given a server that has an error for the allowed name
- When the updater runs
- Then the updater reports the error code
- And nothing changes

#### Give the server the right to run the new program.

- Given a shell of root that gives no rights to other users
- When an operator runs the updater in it
- Then all users can run the new program

#### Do not update while the peer is down.

- Given one of two instances, whose peer does not answer
- When the updater runs
- Then nothing changes
- And an operator can force the update

#### Complete an update that a power loss stopped.

- Given a program that is not the last good one
- When the updater runs
- Then it keeps the program if this is healthy
- And it puts the good one back if not

#### Show the result of the updater in the metrics.

- Given a server and a result of the updater
- When a monitor reads the metrics
- Then the page shows the age of the last good run
- And it shows that a version went back

#### Report a wrong key of the peer as an error, not as a wait.

- Given the second of two instances, whose key file is wrong
- When the updater runs
- Then it fails with an error that names the key
- And nothing changes

## server

### TestListen

The listeners of the serve command.

#### Reply from the address that got the query.

- Given a server that listens on the wildcard address
- When a client sends a query to the second address of the host
- Then the reply comes from that address

#### Limit the TCP connections.

- Given a limit of two connections that wait for a reply
- When a client opens one more connection
- Then the server closes it
- And UDP queries continue

#### Keep a TCP connection open.

- Given a TCP connection
- When the client sends two queries on it
- Then it gets two replies

#### Send the idle time to a client that asks for it (RFC 7828).

- Given a server with `tcp_idle_seconds` of 7
- When a client sends an empty keepalive option over TCP or UDP
- Then the TCP reply has the option with the time in units of 100 ms
- And the UDP reply has no option
- And a TCP reply to a query without the option has none

#### Close a connection after the idle time.

- Given a server with `tcp_idle_seconds` of 1
- When a client sends no query on a TCP connection
- Then the server closes it

#### Answer the queries of one connection concurrently.

- Given a query that the upstream does not answer
- When the client sends a second query on the same connection
- Then the second reply comes first
- And the first reply comes after it, also after the client stops to send

#### Read at most 16 queries in work from one connection.

- Given 16 queries in work that the upstream does not answer
- When the client sends a 17th query
- Then the server reads it only after the first reply
- And all 17 queries get a reply

#### Keep the replies in work after a message that gets no reply.

- Given a query that the upstream does not answer
- When the client then sends a message that is too short
- Then it still gets the reply to the query
- And the server closes the connection

#### Refuse a message that is not valid.

- Given a message with a header and a broken question
- When the server gets it
- Then the reply is FORMERR

#### Send an OPT record with a FORMERR reply for a wrong OPT record.

- Given a query with a correct question and two OPT records
- When the server gets it
- Then the reply is FORMERR
- And the reply has the question and an empty OPT record

#### Ignore a reply.

- Given a message that is a reply
- When the server gets it
- Then the server sends nothing

#### Limit the connections of one client.

- Given a client with sixteen connections that wait for a reply
- When it opens one more
- Then the server closes it
- And another client can connect

#### Give the place of an idle connection to the same client.

- Given a client with sixteen idle connections
- And an older idle connection of another client
- When the first client opens one more and asks for a name
- Then it gets the answer
- And only its oldest connection closes

#### Give the place of an idle connection to a new client.

- Given a limit of two connections
- And one that waits for a reply and a later one that is idle
- When another client connects and asks for a name
- Then it gets the answer
- And the idle connection closes
- And the other connection still gets its reply

#### Do not answer a client that is not permitted.

- Given a config that permits only 127.0.0.1
- When 127.0.0.2 sends a query over UDP and opens a TCP connection
- Then it gets no reply, and the server closes the connection
- And 127.0.0.1 gets its answers
- And the metrics count both without the address

#### Use new permitted networks after a reload.

- Given a server that does not permit 127.0.0.2
- When the config permits it and the server gets SIGHUP
- Then 127.0.0.2 gets an answer

#### Limit the UDP replies to one address.

- Given a limit of one UDP reply for each second
- When a client sends six queries at once
- Then the last reply is truncated and has no answer
- And the client gets the answer over TCP
- And another client gets its answer over UDP

#### Answer queries when nobody reads standard error.

- Given a server whose standard error is a full or a closed pipe
- When a client asks for names that the upstream does not resolve
- Then each query gets a reply
- And the server stops after SIGTERM

#### Stop when nobody reads the query log.

- Given a server whose standard output is a full pipe
- When a client asks for names and the server then gets SIGTERM
- Then each query gets a reply
- And the server stops

#### Do not answer on the open connection of a client that must go.

- Given a client with an open TCP connection
- When a reload does not permit the client any more
- Then the server closes the connection at the next query

### TestReload

The server reads the config again on SIGHUP.

#### Use a new rule after SIGHUP.

- Given a running server with a cached answer
- When a deny rule for the name is added and the server gets SIGHUP
- Then the name is blocked

#### Keep the old config after an error.

- Given a running server with a deny rule
- When the config gets an error and the server gets SIGHUP
- Then it logs the error
- And the rule still blocks

#### Download a new list on reload.

- Given a running server without lists
- When a list with a URL is added and the server gets SIGHUP
- Then the names of the list are blocked

#### Stop the downloads of a removed list.

- Given a server that downloads a list each second
- When the list is removed and the server gets SIGHUP
- Then the downloads stop
- And the name is not blocked

#### Stop at once during a reload.

- Given a reload that waits for a slow list server
- When the server gets SIGTERM
- Then it stops at once

#### Stop a download pass of the old config.

- Given a server that downloads the first of two slow lists
- When the lists are removed and the server gets SIGHUP
- Then it does not download the second list

### TestServe

The serve command answers DNS queries.

#### Forward a query that nothing blocks.

- Given an upstream that knows a name
- When a client asks for the name
- Then the reply has the address of the upstream
- And recursion is available

#### Answer the second query from the cache.

- Given a name that was asked before
- When a client asks for it again in another case
- Then the reply has the same address
- And the upstream got one query

#### Keep the types of a name apart.

- Given a name that was asked for its A record
- When a client asks for its AAAA record
- Then the reply has the AAAA address

#### Pass on and cache a name that does not exist.

- Given a name that the upstream does not know
- When a client asks for it two times
- Then the reply is NXDOMAIN with the SOA record
- And the upstream got one query

#### Pass on a name that has no record of a type.

- Given a name that has only an A record
- When a client asks for its AAAA record
- Then the reply is NOERROR without answers

#### Reply with the null address for a blocked name.

- Given a block list with ||example.com^
- When a client asks for a name below example.com
- Then the address is 0.0.0.0 or ::
- And the upstream gets no query

#### Use the groups of the source address.

- Given a block list for the default group only
- When a client of another group asks for a listed name
- Then the query goes to the upstream

#### Tell Firefox not to use DoH.

- Given the default switches
- When a client asks for the canary domain
- Then the reply is NXDOMAIN

#### Answer a local record without the upstream.

- Given a record for nas.home.example
- When a client asks for its A and AAAA records
- Then the A reply has the address
- And the AAAA reply has no answers

#### Answer over TCP.

- Given a running server
- When a client asks over TCP
- Then the reply has the address

#### Fit a large answer to the client.

- Given an answer that is larger than 512 bytes
- When a client asks without and with a larger UDP size
- Then only the first reply is truncated

#### Fail a query when no upstream answers.

- Given an upstream port that nothing listens on
- When a client asks for a name
- Then the reply is SERVFAIL

#### Listen on IPv4 and IPv6 with the same port.

- Given a config with 0.0.0.0 and [::] on one port
- When the server starts
- Then it answers over both

#### Stop without an error on SIGTERM.

- Given a running server
- When it gets SIGTERM
- Then the exit code is 0

#### Do not start without an upstream.

- Given a config without upstreams
- When the user starts the server
- Then the exit code is 1

#### Do not start without an address.

- Given a config without listen addresses
- When the user starts the server
- Then the exit code is 1

#### Refuse a query when 150 queries wait for the upstream.

- Given an upstream that does not reply
- When 200 queries arrive at once
- Then 50 replies are REFUSED at once

#### Refuse a query above the limit of 100 for one client.

- Given an upstream that does not reply
- When a client that is not on loopback sends 120 queries at once
- Then 20 replies are REFUSED at once

#### Keep the count of waiting queries across a reload.

- Given 100 queries that wait for the upstream
- When the server reloads and 100 more queries arrive
- Then 50 replies are REFUSED at once

#### Do not pass an upstream error code to the client.

- Given an upstream that replies FORMERR
- When a client asks for a name
- Then the reply is SERVFAIL

#### Refuse an EDNS version that is not known.

- Given a running server
- When a client sends a query with EDNS version 1
- Then the reply is BADVERS with EDNS version 0

#### Keep reverse lookups of private addresses at home.

- Given a running server
- When a client asks for the name of a private address
- Then the reply is NXDOMAIN
- And the upstream gets no query

#### Forward reverse lookups of public addresses.

- Given a running server
- When a client asks for the name of a public address
- Then the upstream gets the query

#### Do not share the answer of a CD query.

- Given a client that asks with the CD flag
- When another client asks for the same name
- Then the upstream gets a second query

#### Answer from an expired entry and refresh it.

- Given an answer in the cache that has expired
- When a client asks for the name again
- Then the reply is the old address with a TTL of 30
- And a later reply has the new address

#### Do not let the client wait for the upstream.

- Given an expired answer and an upstream that is silent
- When a client asks for the name two times
- Then each reply has the old address at once
- And the upstream got only one refresh query

#### Do not use an entry that is past the limit.

- Given `serve_stale_seconds` of 0, or of 1 and an older entry
- When a client asks for the name again
- Then the reply has the new address

### TestStandardNames

The server follows the rules of the RFCs for the names that it makes.

#### Give no data, not NXDOMAIN, for a name that has names below it.

- Given records for a name, a service name below it and a wildcard
- When a client asks for the names above the records
- Then the reply is NOERROR without data
- And an unknown name of the domain is NXDOMAIN

#### Send a name that the server does not know to the forward.

- Given a local domain that also has a forward to a DHCP server
- When a client asks for a name that only the DHCP server knows
- Then the reply has the address of the DHCP server
- And a name with local records below it gets no data

#### Add a short SOA record to a negative reply.

- Given a local name, a blocked name and a private address
- When a client asks for a type without data or a name that is not there
- Then the authority has the SOA record with a TTL of 2 seconds

#### Stop a wildcard at a name that exists.

- Given a wildcard and a name below its domain with a TXT record
- When a client asks for the address of that name and a name below it
- Then the first reply has no data
- And the second reply is NXDOMAIN
- And another name below the wildcard has the address

#### Answer the reserved names without the upstream.

- Given upstream data for names of reserved domains
- When a client asks for them
- Then the replies come from the server
- And the upstream gets no query

#### Give NXDOMAIN for the test domain, unless the switch is off.

- Given an upstream with a name in the test domain
- When a client asks for it
- Then the reply is NXDOMAIN and the upstream gets no query
- And with the switch for the domain off the reply has the address

#### Send home.arpa to the upstream when the switch is off.

- Given the switch for home.arpa is off
- When a client asks for a name below it
- Then the upstream gets the query

#### Let a forward answer a reserved name.

- Given a forward for a domain that is below home.arpa
- When a client asks for a name in that domain
- Then the DHCP server answers

#### Answer all types in a private reverse zone.

- Given a name below 10.in-addr.arpa that the upstream knows
- When a client asks for TXT and SOA records
- Then the server answers and the upstream gets no query

#### Send a private reverse zone to the upstream on request.

- Given a switch for one zone and a switch for all zones
- When a client asks for a TXT record in the zone
- Then the upstream answers

#### Send each type for an address of a forward network to its server.

- Given a forward for a network and a server that has a TXT record
- When a client asks for the TXT record of an address
- Then the server of the forward answers
- And the public upstream gets no query

#### Give an HINFO record for ANY.

- Given a local name with an address
- When a client asks for ANY, with and without DO
- Then the reply has one HINFO record

#### Do not ask the upstream when the client does not want recursion.

- Given a name that is in the cache and a name that is not
- When a client asks without the RD flag
- Then the first reply comes from the cache
- And the second reply is REFUSED and the upstream gets no query
- And a local name still has its answer

#### Refuse the types that only a query can have.

- Given a running server
- When a client asks for type 128 (NXNAME) or AXFR
- Then the reply is FORMERR or REFUSED
- And the upstream gets no query

#### Ask the forward before the rule for names with names below them.

- Given a forward that knows app.home.example and a local record below it
- When a client asks for the address of app.home.example
- Then the reply has the address from the DHCP server

#### Give no data for a name that stops a wildcard, not the upstream.

- Given a wildcard and a TXT record below it, outside the local domain
- When a client asks for the address of the TXT name
- Then the reply has no data and the upstream gets no query
- And a name below the TXT name is NXDOMAIN

#### Give no address to the domain of the nested wildcard.

- Given a wildcard for the local domain and one for a name below it
- When a client asks for the name of the second wildcard
- Then the reply has no data

#### Send the DS query for home.arpa to the upstream.

- Given home.arpa as local domain with a record below it
- When a client asks for the DS record of home.arpa
- Then the upstream gets the query

#### Give no data for a reserved name that has local names.

- Given records below home.arpa and test, and a TXT record at a name
- When a client asks for the names above the records
- Then the reply is NOERROR without data

#### Add the SOA record after a local CNAME without data.

- Given a local CNAME to a local name
- When a client asks for a type that the target has not
- Then the reply has the CNAME and the SOA record

#### Answer the SOA query for the local domain.

- Given an unsigned local domain
- When a client asks for its SOA record
- Then the answer section has the record

#### Use the cache for the target of a local CNAME without RD.

- Given a local CNAME to a name that is in the cache
- When a client asks without RD
- Then the reply has the CNAME and the address

#### Stop the wildcard for the target of a local CNAME.

- Given a wildcard, a TXT record below it and CNAMEs to names there
- When a client asks for the address of the aliases
- Then the CNAME has no data, or NXDOMAIN below the TXT name
- And the upstream gets no query

#### Keep the names above a forward network at home.

- Given a forward for a network inside 10.in-addr.arpa
- When a client asks for TXT or SOA records of names above the network
- Then the server answers and the upstream gets no query

#### Give no SOA record for a CNAME or ANY query of an alias.

- Given a local alias
- When a client asks for CNAME or ANY of it
- Then the reply has the CNAME record and no authority
- And a CNAME query for a name without an alias gets an SOA record

#### Answer the SOA query for the local domain, also with a forward.

- Given a forward for the local domain
- When a client asks for the SOA record of the domain
- Then the answer section has the record

### TestTls

DNS over TLS on port 853 for clients.

#### Answer a client that uses TLS.

- Given a server with a certificate
- When a client asks over TLS for a local and a blocked name
- Then each reply is the same as without TLS
- And the connection uses TLS 1.3 and the `dot` protocol

#### Pad a reply to a client that asks for it (RFC 8467).

- Given a server with a certificate
- When a client asks over TLS with the padding option
- Then the size of the reply is a multiple of 468 bytes
- And a reply to a query without the option has no padding

#### Answer queries that share one TLS connection.

- Given a TLS connection
- When the client sends a slow and a fast query, then stops to send
- Then the fast reply comes first, and the slow reply after it
- And the server ends the TLS session after the last reply

#### Refuse a client that has only TLS 1.2.

- Given a server with a certificate
- When a client connects with TLS 1.2 at most
- Then the handshake fails

#### End an idle connection with a TLS close message.

- Given a client that connects and sends nothing
- When the idle time ends
- Then the client gets a TLS close, not a cut connection

#### Use a new certificate without a restart.

- Given a server with a certificate
- When the certificate files change and the user sends SIGHUP
- Then a new connection gets the new certificate

#### Reject a TLS config that cannot work.

- Given a TLS config with a mistake
- When the user checks the config
- Then the error tells what is wrong

#### Refuse a client without a post-quantum key exchange.

- Given a server with a certificate
- When a client connects with TLS 1.3 and only a classical group
- Then the handshake fails

#### Count the TLS connections separately.

- Given a limit of one connection and an open TCP connection
- When a client asks over TLS
- Then it gets the answer
- And the TCP connection stays open

#### Do not start TLS with a client that is not permitted.

- Given a config that permits only 127.0.0.1
- When 127.0.0.2 connects to the TLS port
- Then the server closes the connection

### TestTlsClients

The TLS connections that the server opens.

#### Offer only TLS 1.3, and post-quantum groups first.

- Given a server that uses TLS for one connection
- When the connection starts
- Then it offers only TLS 1.3
- And it offers hybrid ML-KEM key exchange groups first
- And only a list download also offers classical groups

#### Download a list from a host that has only a classical group.

- Given a list host with TLS 1.3 and no post-quantum exchange
- When the server downloads the list
- Then the key exchange passes
- And the download stops only at the certificate of the test CA

## tooling

### TestBench

The script installs only code that it has checked.

#### Run the Pi-hole installer only from a pinned commit.

- Given the script of the bench with a hash of a commit
- When the step checks out another commit
- Then the step fails
- And the installer does not run

#### Run the Pi-hole installer when the commit is the pinned one.

- Given the script of the bench
- When the step checks out the pinned commit
- Then the installer runs

### TestBuildDocs

build_docs.py writes the scenarios of the test files.

#### Write the classes and scenarios of a test file.

- Given a test file with one scenario in a focus area
- When the document is rendered
- Then it has the area, the class, the summary and the steps

#### Reject a scenario that is not complete.

- Given a test docstring without a Then line
- When the document is rendered
- Then the error names the test

#### Find a class that is many levels below the first base class.

- Given a test class that extends the base class of a special case
- When the document is rendered
- Then it has the scenario
- And it does not have the base classes

#### Reject two classes with the same name.

- Given two test files with the same class name
- When the document is rendered
- Then the error names the class

#### Reject a test class that the document would not have.

- Given a test class that does not extend the first base class
- When the document is rendered
- Then the error names the class

## upstream

### TestCname

The server checks the CNAME targets of an answer.

#### Block a name with a label that starts with a hyphen.

- Given a list that has such names in the hosts format
- When a client asks for them, or for a name that points to one
- Then each reply is the null address

#### Block a name that points to a blocked name.

- Given a CNAME chain that ends in a listed domain
- When a client asks for the first name
- Then the reply is the null address for that name

#### Pass on a chain that nothing blocks.

- Given a CNAME chain to a name on no list
- When a client asks for the first name
- Then the reply has the chain and the address

#### Stop the checks at an allowed target.

- Given a chain with an allowed name before a listed domain
- When a client asks for the first name
- Then the reply has the address of the listed domain

#### Decide again for each client on a cached chain.

- Given a chain that a client of another group put in the cache
- When a client of the default group asks for it
- Then the reply is the null address
- And the upstream got one query

#### Block a service record that points to a blocked name.

- Given an HTTPS or SVCB record whose target is in a listed domain
- When a client asks for the record
- Then the reply has no record
- And the query log shows the cause

#### Pass on a service record that nothing blocks.

- Given an HTTPS record for its own name, for a name that a rule
- permits, or for a client whose group does not use the list
- When the client asks for the record
- Then the reply has the record

### TestDnssec

The server validates the answers of the upstream.

#### Do not give old signatures to a client that validates.

- Given an expired answer with a signature that is past or in its time
- And an upstream that is silent
- When a client asks without and then with the DO flag
- Then the query without DO gets the expired answer
- And the query with DO gets it only if the signature is in its time

#### Mark a validated answer as authentic.

- Given a name with a good signature
- When a client asks with the AD flag
- Then the reply has the AD flag and no signatures

#### Send the signatures to a client that asks for them.

- Given an answer in the cache
- When a client asks with the DO bit
- Then the reply has the signature and the AD flag
- And the upstream got one query

#### Do not set AD for a client that does not ask.

- Given a name with a good signature
- When a client asks without AD and DO
- Then the reply has no AD flag

#### Refuse an answer with a wrong signature.

- Given a changed address
- When a client asks for the name
- Then the reply is SERVFAIL without answers

#### Refuse an answer without its signature.

- Given a signed zone
- When the answer has no signature
- Then the reply is SERVFAIL

#### Let a client check for itself.

- Given a changed address
- When a client asks with the CD flag
- Then the reply has the address and no AD flag

#### Validate that a name does not exist.

- Given a signed zone
- When a client asks for a name that it does not have
- Then the reply is NXDOMAIN with the AD flag

#### Validate that a type does not exist.

- Given a name with only an A record
- When a client asks for its AAAA record
- Then the reply is NOERROR with the AD flag

#### Pass on a zone that is not signed.

- Given a delegation without a DS record
- When a client asks for a name in it
- Then the reply has the address and no AD flag

#### Block a name before the validation.

- Given a block list
- When a client asks for a listed name with the AD flag
- Then the reply is the null address without the AD flag

#### Do not start without the trust anchor file.

- Given a config that names a file that does not exist
- When the user starts the server
- Then the exit code is 1

#### Do not validate the reverse zone of a private address.

- Given an upstream with an unsigned private reverse zone
- When a client asks for the SOA record of the zone
- Then the server answers it and the reply is not SERVFAIL

#### Do not validate the names of a negative trust anchor.

- Given an anchor for a name that does not validate
- When a client asks for the name or a name below it
- Then the reply is from the upstream, without the AD flag
- And other names are still validated

#### Validate the names again when a negative trust anchor ends.

- Given an anchor with an end time that is in the future or past
- When a client asks for the name, which does not validate
- Then the reply is SERVFAIL only after the end time

#### Ask the upstream for the keys of a zone only one time.

- Given a signed zone
- When clients ask for different names of the zone
- Then the server asks one time for its key and for each delegation

#### Set CD on all queries to the upstream.

- Given a signed zone and a zone below it
- When a client asks for a name without the CD flag
- Then each query to the upstream has the CD flag

#### Check the DNSKEY set only below a secure delegation.

- Given a zone with a DNSKEY set that has no good signature
- When a client asks for a name in it
- Then the reply is SERVFAIL if the zone has a DS record
- And without a DS record it is the address without the AD flag

#### Accept a signature only from the zone that has the name.

- Given a zone whose addresses have a good signature of the parent zone
- When a client asks for a name in it
- Then the reply is SERVFAIL if the zone has a DS record
- And without a DS record it is the address without the AD flag

#### Find the zone of a name with one query.

- Given a name that has 3 labels more than its zone
- When a client asks for it
- Then the reply has the AD flag
- And the upstream got one NS query for the name and no other

#### Do not use a SHA-1 digest next to a stronger one.

- Given a zone with a right SHA-1 digest in its DS set
- When the set also has a wrong, a right or no SHA-256 digest
- Then the reply is SERVFAIL only for the wrong one
- And a TTL of 0 does not change this

#### Treat a zone with RSASHA1 as not signed.

- Given a zone with RSASHA1 and good or expired signatures
- And a zone with a good algorithm below it
- When a client asks for a name in each zone
- Then the replies have the address and no AD flag

#### Validate a zone with ED448.

- Given a zone with ED448 and good or expired signatures
- When a client asks for a name in it
- Then the reply has the AD flag if the signature is good
- And it is SERVFAIL if the signature is expired

#### Refuse a wrong ED448 signature.

- Given a zone with ED448 whose addresses the parent zone signed
- When a client asks for a name in it
- Then the reply is SERVFAIL

#### Do not accept a false DS set for RSASHA1.

- Given a DS set for RSASHA1 without a signature
- When a client asks for a name in the zone
- Then the reply is SERVFAIL

#### Use one limit for the iterations of NSEC3.

- Given a zone that proves with NSEC3 that a type does not exist
- When a client asks for this type
- Then the reply has the AD flag up to 150 iterations
- And it is SERVFAIL above this limit

#### Limit the CPU time for one query.

- Given 4 zones below each other with 7 false signatures in each set
- When a client asks for a name in the last zone
- Then the server uses a small CPU time, and does not stop

#### Refuse an answer that needs too many checks.

- Given a zone with 60 false signatures in each set
- When a client asks for a name in it
- Then the reply is SERVFAIL and a warning has the reason

#### Do not let slow names stop the others.

- Given 40 queries for names that get no reply
- When a client asks for a name of a signed zone
- Then the reply comes before the others end

#### Validate a name that comes from a wildcard.

- Given a signed wildcard record
- When a client asks for a name below it
- Then the reply has the address and the AD flag

#### Validate a CNAME to a name that comes from a wildcard.

- Given a signed CNAME to a name below a signed wildcard
- When a client asks for the first name
- Then the reply has the address and the AD flag

#### Refuse a wildcard answer for a name that exists.

- Given an attacker that sends a signed wildcard record for a name
- And the NSEC record of this name, which shows that the name exists
- When a client asks for the name
- Then the reply is SERVFAIL

#### Validate the proof that the target of a CNAME does not exist.

- Given a signed CNAME to a name that does not exist
- When a client asks for the address of the first name
- Then the reply is NXDOMAIN with the CNAME and the AD flag
- And the CNAME record itself has the AD flag

#### Do not accept a target without records and without a proof.

- Given a signed CNAME and an attacker that hides the target
- When the attacker changes only the reply for the first name
- Then the client gets the address of the target
- And it is SERVFAIL if the reply for the target is also false

#### Do not accept a false NXDOMAIN for records that exist.

- Given an attacker that changes only the code of a signed reply
- When a client asks for the address or for the CNAME record
- Then the reply has the records and the code NOERROR

#### Validate the proof that the target of a CNAME has no such type.

- Given a signed CNAME to a name that has only an IPv4 address
- When a client asks for the IPv6 address of the first name
- Then the reply has only the CNAME and the AD flag

#### Limit the queries for the targets of a chain.

- Given signed CNAME records, where each reply has only the next one
- When a client asks for the first name
- Then the reply is SERVFAIL
- And the upstream got queries for only 3 targets

#### Refuse a loop of signed CNAME records.

- Given two signed CNAME records that point at each other
- When a client asks for the address of the first name
- Then the reply is SERVFAIL and no AD flag

#### Keep the proof for a CNAME that comes from a wildcard.

- Given a signed wildcard CNAME to a name with only an IPv4 address
- When a client asks for the IPv6 address of a name below the wildcard
- Then the reply has the proof that no closer name exists
- And the proof that the target has no such type

#### Share one time limit between the names of a chain.

- Given signed CNAME records in zones with a slow server
- When a client asks for the first name
- Then the reply is SERVFAIL after the time limit of one validation

#### Answer a DS query for a CNAME to a zone with wrong keys.

- Given a signed CNAME to a zone that has a DS set and a wrong key
- When a client asks for the DS set of the first name
- Then the reply has the CNAME and the same DS set as the zone

#### Give no AD flag if the target has no signature.

- Given a signed CNAME to a name in a zone that is not signed
- When a client asks for the first name and the reply has no target
- Then the client gets the address of the target without the AD flag

#### Ask no more queries for a CNAME that has no signature.

- Given a CNAME in a zone that is not signed
- When a client asks for an address and the reply has only the CNAME
- Then the reply goes to the client without the AD flag
- And the upstream got no query for the target

#### Keep the names out of the warnings without a query log.

- Given a config with or without the query log
- When a name fails the validation and another gets no reply
- Then the warnings have the names only with the query log

#### Refuse a very large answer before the validation.

- Given an upstream that sends 1500 addresses
- When a client asks without and then with the CD flag
- Then the first reply is SERVFAIL and a warning has the reason
- And the second reply has the addresses

#### Limit the memory of the validation results.

- Given a signed zone with large answers
- When a client asks for many names
- Then the memory of the server stays below a limit

### TestRebind

A public name cannot have an address of the home.

#### Block an answer with a private address.

- Given an upstream that gives a private address for a public name
- When a client asks for the name two times and with the CD flag
- Then no reply has a record
- And the log gives the reason for each

#### Pass an answer without a private address.

- Given an upstream that gives public addresses
- When a client asks for an address and an HTTPS record
- Then the replies have the records

#### Permit private addresses for a domain.

- Given a domain in the rebind_allow setting
- When a client asks for a name below the domain
- Then the reply has the private address
- And a name that is an alias for it stays blocked

#### Do not block a local record.

- Given a local record with a private address
- And a local CNAME record for a public name with a private address
- When a client asks for the two names
- Then the local address is in the reply
- And the reply for the alias has only the CNAME record

#### Pass private addresses without the protection.

- Given a config with rebind_protection = false
- When a client asks for a public name with a private address
- Then the reply has the address

### TestUpstreamOptions

The server sends the DNS options that the client needs.

#### Pass the signatures to a client with the DO flag.

- Given a signed zone and a server with `dns.dnssec` off
- When a client asks with DO, and then another client without DO
- Then only the first reply has signatures, and none has AD
- And a second query with DO does not go to the upstream

#### Give the kept signatures to a client that wants no recursion.

- Given a signed zone and a server with `dns.dnssec` off
- When a client asks without DO, and then with DO but without RD
- Then the second reply is REFUSED, not an answer without signatures
- And after a query with DO, the reply without RD has signatures

#### Pass the signatures of a DNSKEY query.

- Given a signed zone and a server with `dns.dnssec` off
- When a client asks for the DNSKEY of the zone with DO
- Then the reply has the signature

### TestLegacyUpstream

The server asks again without EDNS if the upstream refuses it.

#### Ask again without OPT after FORMERR.

- Given an upstream that answers FORMERR to a query with OPT
- When a client asks for a name
- Then the client gets the answer
- And the upstream got two queries, the second one without OPT
- And the next name costs one query only

#### Do not ask twice a server that knows EDNS.

- Given a normal upstream
- When a client asks for a name
- Then the upstream got one query

### TestUnrelatedRecords

The server removes the records that do not belong to the query.

#### Remove a record of another name.

- Given an upstream that adds an A record of another name
- When a client asks for a name, and for an alias of it
- Then the replies have only the records of the chain
- And a later query for the other name goes to the upstream

### TestCaseOfNames

The server sends names with random case to the upstream.

#### Use random case, and give the client its own case.

- Given an upstream that keeps the case of the name
- When a client asks for a name with the case Www.Example.Test
- Then the upstream got a name with another case
- And the reply has the case of the client

#### Do not fail for a server that has no TCP.

- Given an upstream that has only UDP and answers in lower case
- When a client asks for two names
- Then each reply is the answer, not SERVFAIL

#### Do not fail for a server that changes the case.

- Given an upstream that answers with a lower case name
- When a client asks for a name
- Then the client gets the answer, not SERVFAIL

### TestEdnsMemory

The memory of a server without EDNS does not hurt a normal server.

#### Keep EDNS for a server that knows it.

- Given an upstream that knows EDNS, but answers FORMERR for one name
- When a client asks for another name, then for that name, then again
- Then the queries for the other names have an OPT record

#### Do not keep an answer without signatures as a signed answer.

- Given an upstream without EDNS
- When a client with DO asks for a name two times
- Then the second query goes to the upstream too
