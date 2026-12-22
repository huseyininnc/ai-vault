# Security

Please report problems privately: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open
a public issue, and never include a real secret in a report.

Useful reports show that:

- an agent token can read a stored secret, or make the vault send one to a host or path the owner did not allow
- an agent can act without an approval its rule asks for, or change what the owner approved
- a website can talk to the vault
- the database file reveals names or values without the master password

The [limits in the README](README.md#limits) are known: for example, an agent with a free shell under the same user account.

Only the latest release gets fixes.
