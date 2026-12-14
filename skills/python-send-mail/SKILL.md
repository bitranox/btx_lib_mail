---
name: python-send-mail
description: Use when sending email from Python or the shell, especially with large attachments that must not be loaded into memory, RFC 3030 BDAT/CHUNKING, STARTTLS with authentication, multi-host failover, or correct UTF-8 subject and body encoding; when testing code that sends mail without an SMTP server; when a script or agent needs machine-readable mail-sending output; when a pydantic settings model's ValidationError must not leak a password; or when an SMTP relay hangs mid-session or refuses the EHLO greeting. Prefer the `btx_lib_mail` library or its `btx-lib-mail` CLI (zero-install via `uvx --exclude-newer "7 days" btx-lib-mail send ...`) over hand-rolling `smtplib`/`email`, MIME assembly, dot-stuffing, or attachment security checks.
---

# btx_lib_mail - send email from Python or the shell, streamed

> The `btx_lib_mail` repo is itself a Claude Code plugin/marketplace. Install this skill in any
> project with `/plugin marketplace add bitranox/btx_lib_mail` then `/plugin install btx_lib_mail`.
> It is also mirrored in the central bitranox marketplace (https://github.com/bitranox/bitranox-skills)
> as `coding-python-send-mail`.

## When to reach for this (and what to avoid)

| Need                                                  | Use                                                  | Avoid                                             |
|-------------------------------------------------------|------------------------------------------------------|---------------------------------------------------|
| Send mail from Python (multipart, UTF-8, attachments) | `btx_lib_mail.send(...)`                             | hand-rolling `smtplib` + `email` MIME assembly    |
| Send a large attachment on a low-memory box           | `send(..., attachment_file_paths=[...])` (streamed)  | reading the file into RAM, `sendmail(msg_str)`    |
| A logo or picture shown inside the HTML body          | `send(..., inline_images={"logo": path})`            | `data:` URIs, hand-built `multipart/related`      |
| Send from a shell / an agent with nothing installed   | `uvx --exclude-newer "7 days" btx-lib-mail send ...` | installing a mailer, writing a throwaway script   |
| A script must read the result                         | `btx-lib-mail --json send ...`                       | scraping the human text or stderr                 |
| Test code that sends mail, no server                  | `send(..., transport=your_recorder)`                 | patching `smtplib` or your own `send` wrapper     |
| STARTTLS + auth, multi-host failover                  | `send(..., use_starttls=True, credentials=...)`      | rewriting the connect/login/failover loop         |
| Refuse dangerous or sensitive attachments             | built-in attachment security (on by default)         | ad-hoc path checks                                |
| A relay that answers slowly forever                   | `delivery_deadline=` / `--delivery-deadline`         | relying on the socket timeout, killing the thread |
| Slow first byte, or relay rejects the EHLO greeting   | `smtp_local_hostname` / `send(local_hostname=...)`   | patching `socket.getfqdn`, renaming the host      |

## Install / run

Use uv with a cooldown. The package declares only `>=` floors for its dependencies, so `pip`,
`pipx` and a plain `uv tool install` take the newest release of every transitive dependency at
install time; a hijacked release reaches you in the hours before it is yanked. A cooldown makes uv
skip any release younger than N days (7 here), so a hijacked release yanked within that window never
arrives. Details: https://github.com/bitranox/btx_lib_mail/blob/master/INSTALL.md#why-we-recommend-uv-supply-chain-protection

Install uv itself first, if it is missing:

```bash
# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Zero-install (best for agents and one-offs): run the CLI straight from PyPI. Nothing is installed
persistently. `--exclude-newer` goes before the package:

```bash
uvx --exclude-newer "7 days" btx-lib-mail --help
uvx --exclude-newer "7 days" btx-lib-mail send --host smtp.example.com:587 \
  --sender a@example.com --recipient b@example.com --subject "Hi" --body "hello"
```

Install the CLI on PATH (the cutoff is stored in the tool's receipt and kept on upgrade), or add
the library to a project (set the cooldown once in its `pyproject.toml`, then `uv add btx_lib_mail`):

```bash
uv tool install --exclude-newer "7 days" btx_lib_mail
```

```toml
[tool.uv]
exclude-newer = "7 days"
```

For the first seven days after a `btx_lib_mail` release the cooldown hides it: the commands above
succeed but silently run the PREVIOUS release (`--version` shows which), and a command that pins
the new version (`btx-lib-mail==X.Y.Z`, or a floor at it) fails with `No solution found` and a
hint naming `exclude-newer-package`. When you need that release (a fix it ships), keep the
cooldown for every dependency and exempt only this package:

```bash
uvx --exclude-newer "7 days" --exclude-newer-package btx-lib-mail=false btx-lib-mail --version
uv tool install --exclude-newer "7 days" --exclude-newer-package btx_lib_mail=false btx_lib_mail
```

The installed tool's receipt keeps the exemption beside the cooldown. The same applies to any of
your own libraries released in the same week: add one `--exclude-newer-package <name>=false` per
package.

Without uv, `pip install btx_lib_mail` or `pipx install btx_lib_mail` works but has no cooldown.

Requires Python 3.10+. Both `btx_lib_mail` and `btx-lib-mail` are registered commands; `python -m
btx_lib_mail` runs the same CLI with the same exit codes.

## Library usage

```python
import os

from btx_lib_mail import send

send(
    mail_from="alerts@example.com",
    mail_recipients=["oncall@example.com"],  # str or sequence; trimmed, lower-cased, deduped, validated
    mail_subject="build failed",  # UTF-8 is fine (Grüße, emoji, CJK); line breaks, control characters other than TAB, and over 4096 characters are refused
    mail_body="See CI logs.",
    mail_body_html="<p>See CI logs.</p>",  # optional HTML alternative
    smtphosts=["smtp.example.com:587", "smtp-dr.example.com:587"],  # tried in order (failover)
    credentials=("mailer", os.environ["BTX_MAIL_SMTP_PASSWORD"]),  # optional; load the secret at runtime, never a literal
    use_starttls=True,  # default True, verifies the cert by default
)
```

The first seven parameters may be positional; every other one (`credentials`, `use_starttls`,
`timeout`, `delivery_deadline`, the `attachment_*` rules, `config`, `transport`, ...) is
keyword-only. `send` returns `True`; every failure raises (see Errors), so there is no `False` to
check. `raise_on_missing_attachments=False` / `raise_on_invalid_recipient=False` (also `ConfMail`
fields) log a warning and skip a missing or unreadable attachment / an invalid recipient instead
of raising; at least one valid recipient is still required. Each refusal happens before
the first delivery. One call takes at most 1000 recipients (`ConfMail.recipient_max_count`, counted
after duplicates are dropped) and 100 attachments (`attachment_max_count`); `None` lifts either
limit: `send(..., config=ConfMail(recipient_max_count=5000))`, or `conf.attachment_max_count = None`
for every call (`--recipient-max-count` and `--attachment-max-count` on the CLI). An address longer
than RFC 5321 allows (64 characters before the `@`, 254 in all) is refused. Set global defaults on
`conf` and override per call:

```python
import os

from btx_lib_mail import conf

conf.smtphosts = ["smtp.example.com:587"]
conf.smtp_username = "mailer"
conf.smtp_password = os.environ["BTX_MAIL_SMTP_PASSWORD"]  # SecretStr; a plain str is coerced. Per-call kwargs override conf.
```

Change `conf` field by field: rebinding `btx_lib_mail.conf = ConfMail(...)` does not reach
`send()`. Pass `config=` instead when an application holds its own settings object (per-tenant
credentials, a test that must not touch global state). Every value not also passed explicitly is
then read from `config`, and `conf` is not read at all:

```python
import os

from btx_lib_mail import ConfMail, send

tenant_config = ConfMail(
    smtphosts=["smtp.example.com:587"],
    smtp_username="mailer",
    smtp_password=os.environ["BTX_MAIL_SMTP_PASSWORD"],
)
send(
    mail_from="alerts@example.com",
    mail_recipients="oncall@example.com",
    mail_subject="build failed",
    config=tenant_config,
)
```

`ConfMail` field names are NOT the `send()` keyword names: the connection fields carry an `smtp_`
prefix (`use_starttls` -> `smtp_use_starttls`, `starttls_verify` -> `smtp_starttls_verify`,
`timeout` -> `smtp_timeout`, `local_hostname` -> `smtp_local_hostname`, `delivery_deadline` ->
`smtp_delivery_deadline`, `credentials` -> `smtp_username` plus `smtp_password`; `smtp_timeout`
defaults to `30.0` seconds). A key that is not a `ConfMail` field is REFUSED: construction and
`model_validate` raise one `ConfigurationError` (a `pydantic.ValidationError`) listing every
unknown key (each entry's `type` is `extra_forbidden` and its `loc` the key, never the value;
branch on those, not on the message text), so `ConfMail(use_starttls=False)` fails instead of
leaving STARTTLS on. `sorted(ConfMail.model_fields)` lists every valid name. A loader maps each of
its keys onto a field name and drops only the keys it KNOWS are not SMTP settings; never pass "the
rest" through, and never filter down to `model_fields`, which would bring the silent drop back:

```python
from collections.abc import Mapping

from btx_lib_mail import ConfMail

_RENAMED = {
    "use_starttls": "smtp_use_starttls",
    "timeout": "smtp_timeout",
    "starttls_verify": "smtp_starttls_verify",
    "delivery_deadline": "smtp_delivery_deadline",
    "local_hostname": "smtp_local_hostname",
}
_NOT_SMTP_SETTINGS = ("sender", "recipients")  # yours, not ConfMail's


def build_conf(section: Mapping[str, object]) -> ConfMail:
    mapped = {_RENAMED.get(key, key): value for key, value in section.items() if key not in _NOT_SMTP_SETTINGS}
    return ConfMail.model_validate(mapped)  # a key still unknown raises ConfigurationError
```

A `credentials` pair is not a `ConfMail` key either: split it into `smtp_username` and
`smtp_password` before validating. A subclass (`class EmailConfig(ConfMail)`) inherits the
refusal, so `EmailConfig(**email_table)` raises the same `extra_forbidden` error for the app's
own keys (sender, recipients, an attachment directory); map the table as above, or declare those
keys as fields of the subclass. `model_config = ConfigDict(extra="ignore")` on the subclass turns
the refusal off and with it the protection against a misspelled SMTP setting.

The `send()` overrides fall back to the config only on `None` or an empty value of their own type.
For `credentials`, `()` uses the configured credentials, while `""`, `0` or `False` raise
`InvalidInputError`. For `smtphosts`, `[]`, `()` or `""` use the configured hosts, while `0` or
`False` raise `InvalidInputError`. `smtphosts` takes one host
string or a list, tuple, set or frozenset of them; a generator or `range` is refused. A NUL in the
user name or password is refused before any connection (AUTH PLAIN separates its fields with NUL).
`attachment_file_paths` may be a generator such as `Path.glob("*.pdf")`; it is read only one entry
past `attachment_max_count` and refused when it yields more.

`ConfMail` checks every `smtphosts` entry with `validate_smtp_host` when it is built, validated or
assigned, so a malformed host raises `ConfigurationError` (`loc` `("smtphosts",)`, the host never
repeated) at load time instead of at the first `send()`: a port outside 1-65535 or not plain ASCII
digits (`smtp.example.com:58o7`, `:+25`, `:2_5`), an unclosed IPv6 bracket, an IPv6 address
without brackets (`fe80::1`; write `[fe80::1]:25`), bracket content that is not an IP address, a
name DNS can never resolve (`a..b`, `-bad-.example.com`, over 253 characters), a port with no host
name (`:25`), and two hosts
in one entry (`smtphosts="a.example.com:25,b.example.com:25"` is refused; write
`ConfMail(smtphosts=["a.example.com:25", "b.example.com:25"])`). A blank entry, such as an
environment variable that is set but empty, is dropped, so `""` means no hosts. Only the CLI splits
a comma-separated `--host` or `BTX_MAIL_SMTP_HOSTS`; a Python caller splits such a string itself.

A non-ASCII username or password (an umlaut, a non-Latin script) authenticates over RFC 4616 AUTH
PLAIN automatically; stdlib `smtplib.SMTP.login` encodes every AUTH exchange as ASCII and would
otherwise raise `UnicodeEncodeError`. A server offering only LOGIN (no PLAIN) cannot take a
non-ASCII credential: that host's failure is logged as a WARNING (extra `error_type` is
`SMTPNotSupportedError`) and delivery fails over to the next host. Credentials sent with STARTTLS
off are allowed (an internal relay may offer no TLS) and logged as a WARNING naming the host.

### Mailing the machine's owner through its local postfix

When a host or container runs its own postfix that relays outbound mail with its own credential
and `/etc/aliases` forwards `root` to the owner, send alerts through that postfix rather than
putting a relay and its password into every app's config: `smtphosts=["localhost:25"]` and
`use_starttls=False` (the `ConfMail` field is `smtp_use_starttls`; on the CLI `--host localhost:25`
with `--no-starttls`). Address the mail to `root@<myhostname>` from a dotted sender such as
`<app>@<myhostname>`, where `<myhostname>` is what `postconf -h myhostname` prints: postfix
delivers it locally and the alias forwards it. Check first that
`postconf -h myhostname mydestination` shows a dotted `$myhostname` that `mydestination` covers.

Never a bare `root` or `root@localhost`. An ASCII address must match `EMAIL_PATTERN`, a dotted
domain ending in a label of at least two letters, so both are refused before postfix sees them,
and so is `root@<host>` for a single-label host name or sender; `sendmail root` working on the
same box is why the bare name looks right. By default the refusal raises `InvalidInputError`
(`invalid recipient root`). With `raise_on_invalid_recipient=False` the bad address is skipped
with only a WARNING while any valid recipient remains (with none left, `no valid recipients`
raises), so an alert to it is lost without an error. A tool that takes a configurable recipient
should qualify a domain-less value with the host's FQDN in code instead of relying on every
deployment to spell out a full address. Confirm the alert left the box from postfix's own log
(`/var/log/mail.log` or the journal) showing `status=sent` for the relay hop, never from `send()`
returning `True`, which here means only that the local postfix accepted it.

### Internationalised addresses (SMTPUTF8)

`empfänger@müller.de` works as sender or recipient in `send()`, the CLI and
`validate_email_address()` (lengths are UTF-8 octets). The relay MUST offer SMTPUTF8: the message
then goes out as raw UTF-8 headers with `SMTPUTF8 BODY=8BITMIME` on `MAIL FROM`, and a domain is
sent as UTF-8, never punycode. A host that does not offer it raises `SMTPUTF8NotSupportedError`
(from `btx_lib_mail` or `btx_lib_mail.lib_mail`; a `BtxMailError` and a subclass of `smtplib.SMTPNotSupportedError`), logged as a WARNING
with `error_type == "SMTPUTF8NotSupportedError"`; that message fails over to the next host, and
`DeliveryError` follows only when no host offers it. The refusal is about the message, not the host,
so the relay is NOT moved to the back of the host order. Each recipient is a separate message, so
in one `send()` an ASCII recipient (with an ASCII sender) still goes through that relay first and
normally: ASCII-only mail needs no SMTPUTF8. A decomposed
(NFD) sender or recipient is normalised to NFC first, and the NFC form is what goes on the wire.
ASCII-only mail is unchanged and sends no SMTPUTF8 option.

### Errors: one base to catch

Every exception `send()` and `ConfMail` raise on purpose is a `BtxMailError`. Each also subclasses
the builtin a caller would otherwise catch:

| Exception                 | Also a                     | Raised when                                                                                                                                           |
|---------------------------|----------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| `InvalidInputError`       | `ValueError`               | a refused sender, recipient, host, subject, EHLO name, timeout or deadline                                                                            |
| `ConfigurationError`      | pydantic `ValidationError` | a refused `ConfMail` setting (construction, `model_validate*`, assignment)                                                                            |
| `AttachmentNotFoundError` | `FileNotFoundError`        | a required attachment is missing, not a regular file, or cannot be opened                                                                             |
| `AttachmentSecurityError` | -                          | an attachment breaks a security rule (`violation_type` says which)                                                                                    |
| `DeliveryError`           | `RuntimeError`             | every host failed for a recipient; `failed_recipients`, `rejected_recipients` (refused permanently by every host) and `hosts` are tuples to branch on |

`rejected_recipients` is always a subset of `failed_recipients`. A recipient is in it only when
EVERY host answered its `RCPT TO` or `DATA` with a 5xx reply, or lacked SMTPUTF8 for a non-ASCII
address. A 4xx reply (`451 try later`), a refused sender, or one host that failed another way
(connection, TLS, AUTH, timeout) keeps a recipient out of it, so it stays worth retrying.

```python
from btx_lib_mail import BtxMailError, DeliveryError, send

try:
    send("alerts@example.com", ["a@example.com", "b@example.com", "c@example.com"], "disk full", smtphosts=["smtp.example.com:587"])
except DeliveryError as failed:
    # the others were delivered; rejected ones got a permanent 5xx from every host, retrying cannot help
    give_up(failed.rejected_recipients)
    retry_later([r for r in failed.failed_recipients if r not in failed.rejected_recipients])
except BtxMailError as refused:
    report(refused)  # anything else the library refused, before any delivery
```

An attachment the operating system refuses to open (no read permission, a name too long, a
symlink loop) is reported like a missing file, never as a bare `OSError`: `AttachmentNotFoundError`
(`... can not be read (EACCES)`), or a warning and a skip with `raise_on_missing_attachments=False`.

### Testing code that sends mail (no server, no patching)

`send()` hands each recipient's message to a `Transport`: any object with
`deliver(*, host, sender, recipient, message, delivery)`. Pass a recording one with
`transport=` and assert on what it received; do not patch `smtplib` or your own wrapper around
`send`. `message` is a seekable binary stream at its first byte (rewound before every host
attempt); `delivery` is a frozen `DeliveryOptions`. Raise from `deliver` to make that host fail.

| `DeliveryOptions` field | Type                      | Meaning                                                  |
|-------------------------|---------------------------|----------------------------------------------------------|
| `credentials`           | `SmtpCredentials \| None` | `None`: no AUTH; else `.username: str`, `.password: str` |
| `use_starttls`          | `bool`                    | STARTTLS before AUTH                                     |
| `starttls_verify`       | `bool`                    | verify the server certificate during STARTTLS            |
| `timeout`               | `float`                   | socket timeout, seconds                                  |
| `local_hostname`        | `str \| None` = `None`    | EHLO name; `None`: the host's own                        |
| `deadline`              | `float \| None` = `None`  | ceiling on one SMTP session, seconds; `None`: none       |

Read the credentials by name, `delivery.credentials.username` and `.password`; the password is
plaintext, so never log or record it. `repr()`, `str()` and an f-string of `SmtpCredentials` or
`DeliveryOptions` leave it out, but `SmtpCredentials(username, password)` is still a `NamedTuple`:
indexing, unpacking, `"%s %s" % creds`, `*creds`, `tuple()` and `_asdict()` all expose the password,
so log `.username`, never the tuple's contents. Build it positionally or with those keywords. A
test that calls `deliver` directly builds the options with keywords, the first four required:
`DeliveryOptions(credentials=SmtpCredentials("mailer", "pw"), use_starttls=False,
starttls_verify=True, timeout=10.0)`, with `from btx_lib_mail import DeliveryOptions,
SmtpCredentials`.

```python
from email import message_from_bytes, policy
from typing import IO

from btx_lib_mail import DeliveryOptions, send


class RecordingTransport:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, bytes]] = []

    def deliver(self, *, host: str, sender: str, recipient: str, message: IO[bytes], delivery: DeliveryOptions) -> None:
        self.sent.append((host, recipient, message.read()))


def test_alert_goes_to_oncall() -> None:
    transport = RecordingTransport()

    send("alerts@example.com", "oncall@example.com", "disk full", "90% used", smtphosts=["smtp.example.com"], transport=transport)

    host, recipient, raw = transport.sent[0]
    assert (host, recipient) == ("smtp.example.com", "oncall@example.com")
    message = message_from_bytes(raw, policy=policy.default)
    assert message["Subject"] == "disk full"
    body = message.get_body(("plain",))
    assert body is not None and body.get_content() == "90% used\r\n"
```

**Parse the recorded bytes with `policy=policy.default`.** The default `compat32` policy returns a
long subject still folded (`"...three times\r\n within the last hour"`) and a non-ASCII one as its
encoded word (`"=?utf-8?q?Gr=C3=BC=C3=9Fe?="`), so an equality assert fails on a correct mail, and
its `Message` has no `get_body`; `policy.default` returns both subjects exactly as passed to
`send`. `get_content()` returns the text with CRLF line ends, ending in a line break even when the
body did not: a `mail_body` of `"a\nb"` reads back as `"a\r\nb\r\n"`.

Application code that wraps `send` should accept and forward a `transport` argument so its own
tests can inject the recorder. The CLI takes one through its context:
`CliRunner().invoke(cli, ["send", ...], obj=CliContext(transport=recorder))` with
`from btx_lib_mail.cli import CliContext, cli`.

**A test that patches `smtplib.SMTP` intercepts nothing.** The library connects through its own
subclass of `smtplib.SMTP`, created when the module is imported, so `patch("smtplib.SMTP")` never
replaces it: the mock is never called and the test opens a REAL connection to every host in
`smtphosts`. It fails with `DeliveryError` (a `RuntimeError`) reading
`following recipients failed "[...]" on all of following hosts`, after one log line per host naming
the real socket error, and a host that answers gets a real SMTP session. A better mock is not the
fix: add `transport: Transport | None = None` to your own send wrappers (`from btx_lib_mail import
Transport`), pass it on to `send()`, inject the recorder above, and assert on what it recorded
(host, recipient, the parsed message), never on a bare `True`: `send` returns `True` whenever it did
not raise, so that check proves nothing about what was sent.

### Inline images (a logo inside the HTML body)

The `send()` keyword `inline_images` (there is no `ConfMail` field for it)
maps a Content-ID to an image file; the HTML shows each one as
`<img src="cid:<Content-ID>">`, and the image travels inside the message, so no remote URL has to
be loaded and no `data:` URI is needed. It requires `mail_body_html`:

```python
from pathlib import Path

from btx_lib_mail import send

send(
    mail_from="shop@example.com",
    mail_recipients="customer@example.com",
    mail_subject="Your order has shipped",
    mail_body="Your order has shipped.",  # plain-text alternative
    mail_body_html='<img src="cid:logo" alt="Shop" width="200"><p>Your order has shipped.</p>',
    smtphosts=["smtp.example.com:587"],
    inline_images={"logo": Path("assets/logo.png")},
)
```

The HTML and the images go out as `multipart/related`, inside `multipart/alternative` when there is
a plain body and inside `multipart/mixed` when there are attachments; each image part carries
`Content-ID: <key>` and `Content-Disposition: inline`. Without `inline_images` the message is
unchanged. A Content-ID is 1 to 250 printable ASCII characters other than space, `<`, `>` and `"`;
a bad one, or images without `mail_body_html`, is an `InvalidInputError`. Only the extensions in
`INLINE_IMAGE_TYPES` are accepted (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`); another one is an
`AttachmentSecurityError` (`EXTENSION`). Every image passes the attachment security checks, and a
violation always raises, even with `attachment_raise_on_security_violation=False`; a missing image is
always an `AttachmentNotFoundError`, because the HTML references it. Images do not count toward
`attachment_max_count`, but `attachment_max_size_bytes` applies to each one (`SIZE`). The library
does not read the HTML: an image nothing references is sent anyway, and a `cid:` with no entry shows
as a broken image.

Mind the default blocked directories, which are the attachment ones: an image under `/root`, `/var`
or `/etc` (a package installed for root by `uv tool install` lives under `/root/.local`) is refused
as `DIRECTORY`. Ship the image from a path outside them (install the tool elsewhere, e.g. with
`UV_TOOL_DIR`), or pass `attachment_blocked_directories` / `attachment_allowed_directories` for that
call; both govern inline images exactly as they govern attachments.

On the CLI, `--inline-image CID=PATH` (repeatable, split at the first `=`, no environment
variable); without `--html-body` the send is refused with exit code `22`.

### Large attachments (streamed, bounded memory)

Attachments are streamed from disk and sent to the server in chunks, so a multi-gigabyte file never
has to fit in RAM. The trade is temporary disk, not memory: the encoded message body needs scratch
disk of about 1.37x the attachment (base64 with CRLF line breaks), once per `send()` however many
recipients there are.

```python
from pathlib import Path
from btx_lib_mail import send

send(
    mail_from="backups@example.com",
    mail_recipients="archive@example.com",
    mail_subject="nightly dump",
    mail_body="Attached.",
    smtphosts=["smtp.example.com:587"],
    attachment_file_paths=[Path("/data/backup-20GB.tar")],
    attachment_max_size_bytes=20 * 1024**3,  # REQUIRED for big files: the default cap is 25 MiB
)
```

The default `attachment_max_size_bytes` is 25 MiB, so a large file is rejected until you raise the
cap. Raise it by passing a byte count bigger than the file. Do NOT pass `None` here: on the call it
is the sentinel for "no override", so the 25 MiB default still applies and the send fails anyway.
`None` disables the check only on the CONFIG object. The server's own `SIZE` limit still applies.
The default extension blocklist also refuses common archive and package formats (`.bin`, `.deb`,
`.rpm`, `.apk`, `.jar`, `.appimage`) whatever their size; `.tar`, `.gz` and `.zip` pass.

### A deadline for the whole SMTP session

`smtp_timeout` (`--timeout`, `BTX_MAIL_SMTP_TIMEOUT`) bounds each socket read or write, so a relay that answers one byte at a time never
trips it and a session can hang for hours. Bound the whole session (one recipient via one host)
with `delivery_deadline=` (or `ConfMail.smtp_delivery_deadline`, `--delivery-deadline`,
`BTX_MAIL_SMTP_DELIVERY_DEADLINE`), in seconds. Past it the socket is shut down, that host counts
as failed (`TimeoutError` in its WARNING) and the next host is tried. It is unset by default.

## CLI

Keep the password out of the process list: read it from a file or stdin with `--password-file`
(`-` is stdin), or from the `BTX_MAIL_SMTP_PASSWORD` environment variable. `--password` puts it on
the command line, where `ps` and shell history show it.

```bash
uvx --exclude-newer "7 days" btx-lib-mail send \
  --host smtp.example.com:587 \
  --sender alerts@example.com \
  --recipient oncall@example.com \
  --subject "Ping" --body "Smoke test" \
  --attachment /data/report.pdf \
  --username user \
  --password-file - <"/path/to/credential_file" \
  --starttls \
  --attachment-max-size 5000000000    # raise the 25 MiB default for a large attachment
```

Authentication needs both a username and a password; with only one of them the mail is sent
without authenticating. STARTTLS is on by default; for a relay without TLS (port 25 on an internal
network) pass `--no-starttls` or set `BTX_MAIL_SMTP_USE_STARTTLS=false`, otherwise every host fails
with `SMTPNotSupportedError: STARTTLS extension not supported by server`.

Settings resolve, per setting: the command-line option, then the `BTX_MAIL_*` environment
variable, then the `KEY=value` env file, then the library's `conf`. The env file is `.env` in the
working directory when it is a regular file; `--env-file PATH` (or `BTX_MAIL_ENV_FILE`) names
another file to read INSTEAD (a key it lacks is not looked up in `./.env`). A `.env` can set the
relay and switch STARTTLS off, so run `send` only where you trust it; when no source gives a host
(`conf.smtphosts` is empty by default), `send` stops with "Provide at least one SMTP host",
exit code `2`, and sends nothing. The recipients have no `conf` value: they come from
`--recipient`, `BTX_MAIL_RECIPIENTS` or the env file. An empty or whitespace-only value counts as
unset. The environment variable names
are NOT mechanically derived from the flags - `--host` reads `BTX_MAIL_SMTP_HOSTS`, `--recipient`
reads `BTX_MAIL_RECIPIENTS`, `--sender` reads `BTX_MAIL_SENDER` (else the first recipient),
`--username` reads `BTX_MAIL_SMTP_USERNAME`, `--starttls/--no-starttls` reads
`BTX_MAIL_SMTP_USE_STARTTLS`, `--starttls-verify` reads `BTX_MAIL_SMTP_STARTTLS_VERIFY`, `--timeout`
reads `BTX_MAIL_SMTP_TIMEOUT`, `--recipient-max-count` reads `BTX_MAIL_RECIPIENT_MAX_COUNT`, and the
`--attachment-*` rules read `BTX_MAIL_ATTACHMENT_{ALLOWED_EXT,BLOCKED_EXT,ALLOWED_DIRS,BLOCKED_DIRS,
MAX_SIZE,MAX_COUNT,ALLOW_SYMLINKS,RAISE_ON_SECURITY}` (booleans take `1/true/yes/on` and
`0/false/no/off`). The MESSAGE-CONTENT options have no environment
variable at all: `--subject`, `--body` (both required), `--html-body`, `--attachment` and `--inline-image` must be
passed on the command line.

For a script or an agent, put `--json` (`-j`; or `--json-bare` for the payload alone) BEFORE the
subcommand; `btx-lib-mail --version` shows which release `uvx` resolved. Every command prints exactly one JSON document on stdout; warnings stay on stderr:

```bash
btx-lib-mail --json send --host smtp.example.com:587 --recipient a@example.com --subject s --body b
# {"ok": true, "command": "send", "data": {"sender": ..., "recipients": [...], "hosts": [...]}, "skipped": []}
# on failure: {"ok": false, "command": "send", "error": {"type": "DeliveryError", "message": ...,
#              "failed_recipients": [...], "rejected_recipients": [...], "hosts": [...]}, "skipped": [...]}
```

`failed_recipients`, `rejected_recipients` and `hosts` appear only for a `DeliveryError`; every other failure carries
`type` and `message` alone. `data.recipients` lists the addresses delivered to (trimmed,
lower-cased when ASCII, each once). `skipped` lists what was left out, each as `{"kind":
"attachment" | "recipient", "value": ..., "reason": ...}`: with `--attachment-warn`, the attachments
that broke a security rule (a missing attachment still fails); recipients appear only when an
embedding application sets `conf.raise_on_invalid_recipient = False`. So a partial delivery reads
differently from a complete one. Exit codes are the same with and without
`--json`: `0` success, `1` delivery failed or an attachment broke a security rule, `2` a usage
error or a missing attachment, `22` (Windows `87`) a refused value. Other commands: `info`,
`hello`, `validate-email`, `validate-smtp-host` (the two `validate-*` take a positional
argument), and `fail`, which raises on purpose to show the traceback and exit-code handling
(`--traceback fail` prints the full traceback). Run `uvx --exclude-newer "7 days" btx-lib-mail send --help` for every option.

**Give a repeated test mail a distinct subject.** Gmail groups messages with the same subject from
one sender into one conversation, so the second and third send of the same test mail look as if
they never arrived. Put the send time or a counter in the subject
(`--subject "Layout test $(date +%H:%M:%S)"`, or an f-string in `mail_subject=`). When a recipient
reports that a resend never arrived, check acceptance before investigating the relay: `send`
returning `True` (or `"ok": true` under `--json`) means one of the configured `smtphosts` accepted
a copy for every recipient that was not skipped (listed under `skipped` in `--json`, logged as a
WARNING by `send()`). Failover runs per recipient, so two copies
can leave through different hosts: the DEBUG line `mail sent to "<recipient>" via host "<host>"`
names the host for each, and that host's own log shows whether the recipient's server answered
`250`. If it did, point the recipient at the conversation thread and the spam folder; nothing is
wrong with the relay.

## Streaming and BDAT (how delivery works)

- The message body (with every attachment) is encoded once into a disk-backed spool; each
  recipient's message is its header lines plus that spool, streamed to the socket in fixed-size
  chunks, so peak memory is roughly one chunk regardless of attachment size.
- When the server advertises `CHUNKING` (RFC 3030) the body is sent as length-prefixed `BDAT`
  chunks; otherwise the classic `DATA` phase is used with dot-stuffing. This is automatic per host.
- STARTTLS and authentication happen before either path. Certificate verification is on by default;
  opt out for an internal self-signed relay with `starttls_verify=False` (or `--no-starttls-verify`),
  which keeps the channel encrypted but skips validation.
- Every recipient gets its own message over its own connection, even from one `send()` call with a
  list; there is no Cc/Bcc and no connection reuse. Per-connection cost therefore multiplies by the
  number of recipients.

### The EHLO name (slow first byte, relay rejects the greeting)

The client announces itself in `EHLO` with the name from `send(local_hostname=...)`, else
`ConfMail.smtp_local_hostname` (on `conf` or on your `config=`); on the CLI, `--local-hostname`, else
`BTX_MAIL_SMTP_LOCAL_HOSTNAME`. Unset, it is this host's fully qualified name found by reverse DNS
(an address literal such as `[192.0.2.7]` when the name has no dot), looked up once per process and
reused. The lookup runs in the background and the deadline still holds: with `delivery_deadline` set,
a delivery waits for it, before connecting, at most half the time the deadline has left, then
announces its connection's own address as an address literal (`[192.0.2.7]`, `[IPv6:2001:db8::7]`),
and the deliveries after the lookup finishes announce the name it found. Without a deadline the
lookup is waited for. Set it when a send stalls before the first byte reaches the relay while the
relay itself answers instantly (slow reverse DNS), or when the relay refuses the greeting
(`501 ... HELO/EHLO argument invalid`), typically from a container whose hostname has no domain part:

```python
from btx_lib_mail import ConfMail, send

config = ConfMail(smtphosts=["smtp.example.com:587"], smtp_local_hostname="alerts.example.com")
send(mail_from="alerts@example.com", mail_recipients=["a@example.com", "b@example.com"], mail_subject="disk full", config=config)
```

The name must be non-empty printable ASCII without spaces; anything else is refused before a
connection opens (`ConfigurationError` on `ConfMail`, `InvalidInputError` from `send()`). Changing
the container's hostname is not needed.

A real-socket timing test of code that relies on the deadline (a watchdog freeing a worker slot, a
bound on one send) also sets the EHLO name explicitly. Otherwise the FIRST send of each process
spends up to half the time the deadline has left on the reverse-DNS lookup and may announce the
address literal; deliveries after the lookup finishes reuse the name, and that first send has
only the rest of its deadline for the session itself, so on a slow relay it can time out where
later sends succeed. That shows only where reverse DNS is slow (containers, macOS runners), so
the test flakes there and passes on a host that resolves its own name at once. A test can also
replace the lookup with
`transport=SmtplibTransport(local_hostname_lookup=lambda: "test.example.com")`
(`from btx_lib_mail.lib_mail import SmtplibTransport`); the lookup runs once per transport.

## Attachment security

Attachments are checked before any bytes are read, and rejected for: a `..` path component, a
symlink as the last path component (unless `attachment_allow_symlinks=True` /
`--attachment-allow-symlinks`), sensitive paths (`/.ssh/`, `/id_rsa`, `/.env`,
`/.aws/credentials`, `/.netrc`, `/.git-credentials`, `/.pypirc`, `/token`, `/password`, and more;
case ignored on macOS and Windows, exact on Linux), system directories, dangerous extensions, and
oversize payloads. The defaults are exported constants: `SENSITIVE_PATH_PATTERNS` (always applied),
`DANGEROUS_DIRECTORIES_POSIX` / `DANGEROUS_DIRECTORIES_WINDOWS` (the running platform's set is the
default blocked directories), and the two extension sets below. Extend a default from its constant
rather than retyping it:
`send(..., attachment_blocked_extensions=DANGEROUS_EXTENSIONS_POSIX | DANGEROUS_EXTENSIONS_WINDOWS | {".docm"})`.
The dangerous-extension default is the SAME on every platform: the union of
`DANGEROUS_EXTENSIONS_POSIX` and `DANGEROUS_EXTENSIONS_WINDOWS`, because the recipient's system
decides what an attachment runs as, so a Linux sender refuses `invoice.exe` and `run.bat`. The
extension is read after trailing dots and spaces are dropped (`report.exe.` is `.exe`) and compared
without case; an extension set given to `send()` or `ConfMail` is normalised the same way
(`{"PDF"}` equals `{".pdf"}`).

After its checks each file is opened ONCE, compared with what was checked, and encoded once; every
recipient gets the bytes of that file. A path swapped afterwards for a symlink or another file is
refused as `CHANGED`, and a file that grows past the size limit while it is read is refused as
`SIZE`. A file name holding a control character (CR, LF, NUL, ESC, ...), a bidirectional
formatting character (U+202E can make `.xlsm` display as `.pdf`) or an invalid UTF-8 byte is
refused as `FILENAME`.

Violations raise `AttachmentSecurityError` by default, or log-and-skip with
`attachment_raise_on_security_violation=False`; even then, a violation found while the message is
composed that names no attachment still in it is raised, because composing again would meet it
again. There are whitelist modes
(`attachment_allowed_extensions`, `attachment_allowed_directories`). Because dangerous extensions
and system directories are blocked by default, pass `attachment_blocked_extensions=frozenset()` (or
an allowlist) as a `send()` keyword when you deliberately send such a file. On the CLI an empty
`--attachment-blocked-ext` keeps the default; pass `--attachment-allowed-ext .exe` (allowlist mode
replaces the blocklist) instead.

Branch on the refusal's `violation_type`, an `AttachmentViolation` member (`PATH_TRAVERSAL`,
`SYMLINK`, `SENSITIVE_PATTERN`, `DIRECTORY`, `EXTENSION`, `SIZE`, `CHANGED`, `FILENAME`), never on
the message text:

```python
from btx_lib_mail import AttachmentSecurityError, AttachmentViolation, send

try:
    send(...)
except AttachmentSecurityError as refused:
    if refused.violation_type is AttachmentViolation.EXTENSION:
        print(f"{refused.path.name}: this file type may not be attached")
    elif refused.violation_type is AttachmentViolation.DIRECTORY:
        print(f"{refused.path.name}: files from that folder may not be attached")
    else:
        raise
```

An empty blocked set on a `ConfMail` (or on `conf`) is different from the `send()` keyword:
`ConfMail` refuses an empty `attachment_blocked_extensions` or `attachment_blocked_directories`
with a `ConfigurationError` unless that axis's allowlist is set or
`attachment_allow_empty_blocklists=True` (one bool for both axes; it changes nothing while both
sets are non-empty), because it would block nothing. A config file whose `[]` means "use the
library defaults" must have that key DROPPED before the mapping reaches `ConfMail`, never passed
through (the mapping here is already keyed by `ConfMail` field names). A blank entry is dropped from
every extension and directory set, so `[""]`, what splitting an empty setting yields, is an empty
set too:

```python
from collections.abc import Mapping

from btx_lib_mail import ConfMail

_EMPTY_MEANS_DEFAULT = ("attachment_blocked_extensions", "attachment_blocked_directories")


def _is_empty(value: object) -> bool:
    return isinstance(value, list) and not any(str(item).strip() for item in value)


def build_conf(loaded: Mapping[str, object]) -> ConfMail:
    kept = {key: value for key, value in loaded.items() if not (key in _EMPTY_MEANS_DEFAULT and _is_empty(value))}
    return ConfMail.model_validate(kept)
```

## Secrets in your own settings models

A settings model of your own that holds a password must name every secret field in
`credential_fields`, a `ClassVar`, so a `pydantic.ValidationError` raised while validating it never
carries the value. Listing the name is what keeps it out of errors, whatever the field's type;
declaring the field `SecretStr` also masks it in the model's own `repr()`. Subclassing `ConfMail`
does not cover a field you add: EXTEND the inherited set (it already protects `smtp_password` and
`smtphosts`), never replace it, and keep `credential_fields` a `ClassVar` (annotated as below, or
assigned with no annotation at all):

```python
from typing import ClassVar

from pydantic import SecretStr

from btx_lib_mail import ConfMail


class ServiceSettings(ConfMail):
    credential_fields: ClassVar[frozenset[str]] = ConfMail.credential_fields | {"db_password"}
    db_password: SecretStr
```

A model that holds no SMTP settings inherits `btx_lib_mail.SecretSafeModel` directly and lists its
own secret fields the same way. `credential_fields` is checked when the class is defined: a name
that is not a declared field (a typo such as `db_pasword`, or an alias listed instead of its field
name), a plain str, or an annotation without `ClassVar` raises `TypeError` at import, because each
would protect nothing.

A plain pydantic model you cannot rebase onto `SecretSafeModel` gets the same treatment from
`redact_validation_error`. Its return value is a new `ValidationError` whose `str()`, `errors()` and
`json()` are safe to log. Raise the redacted copy OUTSIDE the `except` block: raised inside it, the
unredacted original stays reachable as `__context__`.

```python
from pydantic import ValidationError

from btx_lib_mail import redact_validation_error


def load_api_settings(raw: dict[str, object]) -> ApiSettings:
    try:
        return ApiSettings.model_validate(raw)
    except ValidationError as caught:
        original = caught
    raise redact_validation_error(original, credential_fields=frozenset({"api_token"}))
```

## Reference

The API and CLI surface is discoverable from the INSTALL (always matches your version): run
`uvx --exclude-newer "7 days" btx_lib_mail --help` and `uvx --exclude-newer "7 days" btx_lib_mail send --help` for every CLI option, and
`python -c "import btx_lib_mail as m; help(m)"` for the public API - `send`, `conf`, `ConfMail`,
`Transport`, `DeliveryOptions`, `SmtpCredentials`, `validate_email_address`, `validate_smtp_host`, the exceptions
(`BtxMailError`, `InvalidInputError`, `ConfigurationError`, `AttachmentNotFoundError`,
`AttachmentSecurityError`, `DeliveryError`), `AttachmentViolation`, `SecretSafeModel`,
`redact_validation_error`, `REDACTED_INPUT` (the `"[redacted]"` stand-in a redacted error input
reads as), `logger` (the `btx_lib_mail` logger, to attach a handler or set a level),
`INLINE_IMAGE_TYPES` (the image extensions `inline_images` accepts), and the
attachment-security constants, all re-exported from the package root. The root also exports the
scaffold helpers behind the `hello` and `fail` commands (`CANONICAL_GREETING`, `emit_greeting`,
`noop_main`, `raise_intentional_failure`, `print_info`);
they are left out of this skill on purpose, since nothing about sending mail uses them.

Narrative detail (every `ConfMail` field, settings precedence, JSON output, exit codes, streaming,
attachment security) lives in the repo docs (NOT shipped in the pip wheel), on the default branch
so they track the latest release you get from `uv`:
`https://github.com/bitranox/btx_lib_mail/blob/master/README.md` and, under
`https://github.com/bitranox/btx_lib_mail/blob/master/docs/`, the files `api.md`, `cli.md`,
`configuration.md`, `streaming.md`, `attachment-security.md`.
