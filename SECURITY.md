# Security policy

`pwk` holds API tokens for your Passwork server and decrypts your passwords with your
master key, so security reports are very welcome.

## Supported versions

Only the latest release receives security fixes. While the project is 0.x, fixes go into
a new 0.x release; there are no backports.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately instead:

1. Open
   [Report a vulnerability](https://github.com/XeS0r/pwk-cli/security/advisories/new)
   (repository tab "Security" → "Report a vulnerability").
2. Describe what is affected (which command, the session handling, the cryptography, the
   install scripts), how to reproduce it, and what an attacker could gain.

Only the maintainer and you can see the report.

## What to expect

- A first response within **7 days**, on a best-effort basis (this is a one-person
  project).
- We agree on the fix and the timing together. The fix is developed privately and
  released, and then the advisory is published, with credit to you unless you prefer
  otherwise. A CVE can be requested through GitHub if appropriate.

Vulnerabilities in the Passwork server itself belong to its vendor; reports on how `pwk`
uses the API are in scope.

## Threat model

What `pwk` protects, and what it does not. The details are in
[docs/design.md](docs/design.md#configuration-profiles-and-session).

### On disk

- The session file `$XDG_STATE_HOME/pwk/<profile>/session.json` (mode 0600,
  directory 0700) holds the host and the **API token pair in plain text**, like `bw`
  keeps its session data. Anyone who can read it as you, or as root, can call the API as
  you until the tokens expire or are revoked in the web interface. Without client-side
  encryption on the server, that is enough to read your passwords. `pwk auth logout`
  deletes the file.
- The **master key never lands on disk unsealed**. `pwk auth unlock` seals it with
  AES-256-GCM under a random 32-byte session key, bound to the profile and the expiry
  time; only the ciphertext is written to the session file.
- Files that `pwk inject -o` and `pwk item attachment get -o` write are created with
  mode 0600.

### In the environment

- The session key lives only in `PWK_SESSION` (or `PWK_SESSION_<PROFILE>`) of your
  shell. Session file and variable together open the master key; each alone does not.
  Processes running as you can usually read both (`/proc/<pid>/environ`), so the session
  protects against a copied file or a leaked variable, not against malware in your
  account.
- An unlocked session expires after 12 hours by default (`unlock --timeout`,
  `session_timeout`); `pwk auth lock` ends it at once by removing the sealed master key.
- `PASSWORK_MASTER_KEY` in CI is the derived master key itself. Treat it like the master
  password: a masked CI secret, never in logs or images.
- Master password and tokens are read from the terminal without echo or from stdin,
  never from command line arguments, where other users could see them in `ps`.
- `pwk run` masks resolved values in the output of the command it runs, as a guard
  against accidental logging. The command itself gets the secrets in its environment and
  can do anything with them.

### In memory

Secrets are kept in buffers that are zeroed when dropped and never printed by `Debug`.
This narrows, but does not close, the window for core dumps and swap.

## RSA and the Marvin attack (RUSTSEC-2023-0071)

`pwk` decrypts vault passwords with your RSA private key. Versions up to 0.2.0 used
`rsa` 0.9, which has a timing side channel in private-key operations, the "Marvin
attack" ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)),
and the dependency audit ignored that advisory. `pwk` 0.2.1 uses `rsa` 0.10, the release
the advisory names as fixed: constant-time big-number arithmetic and blinding, and
PKCS#1 v1.5 decryption with implicit rejection, which answers a bad padding with
pseudo-random bytes instead of an error. The audit (`checks.audit`) no longer ignores
any advisory.

PKCS#1 v1.5 stays because Passwork needs it: vault passwords encrypted for 1024-bit keys
do not fit into OAEP-SHA-256, and the official Python client encrypts them with PKCS#1
v1.5 (docs/protocol.md). Since implicit rejection never fails, `pwk` accepts a decrypted
vault password only if it looks like one (at least 16 printable ASCII characters), so a
corrupted or forged ciphertext cannot become a vault password that new item keys are
encrypted with.
