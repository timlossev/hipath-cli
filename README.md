# hipath-cli

Command-line access to HiPath 3000 phone systems, without the Windows
Manager T / Manager E software.

Manager T includes an "Online" mode that emulates the system's admin telephone:
an 8-line display, a keypad and a few function keys. These Perl scripts speak
the same protocol, so you can work through the admin menus from a terminal, script
key presses, or pull the system's event log.

| Script | Purpose |
| --- | --- |
| `hipath_cli.pl` | Interactive admin phone session |
| `hipath_log_collector.pl` | Downloads the event log and prints it as text |

The protocol was worked out from captured traffic and is described in
[docs/PROTOCOL.md](docs/PROTOCOL.md). The original scripts date from 2010 and were used
with HiPath 3000 series systems, including the 3800. The current version has been
tested against a simulated system and recorded traffic, not yet against real
hardware. This is an unofficial project, not affiliated with or supported by the
manufacturer. Use it only on systems you are authorized to
administer.

## Requirements

- Perl 5.14 or later with [Net::Telnet](https://metacpan.org/pod/Net::Telnet)
  (`cpan Net::Telnet`, or `apt install libnet-telnet-perl`)
- Either IP access to the HiPath on TCP port 7000, or a dialer (see
  [Connecting through a dialer](#connecting-through-a-dialer))

## Quick start

```sh
perl hipath_cli.pl --direct=192.0.2.10 --auth
```

`--auth` logs in with the factory default engineering account, `31994`.
After login the display is shown, followed by a prompt. `*95` opens the
administration menu, which asks for a user name and password:

```text
HIPATH [192.0.2.10]> *95
HIPATH [192.0.2.10]> 31994!OK
HIPATH [192.0.2.10]> 31994!OK
+------------------------+
|                 System |
|------------------------|
| 11 Gebührenerfassung   |
| 12 zentrale Kurzwahl   |
| 13 Projektkennzahlen   |
| 14 Station einrichten  |
| 15 Amtsberechtigungen  |
| 16 kommende Rufe      >|
+------------------------+
HIPATH [192.0.2.10]> quit
```

The display is printed after every line of input. It is left out above except for
the last one.

To run key presses from a script, use `--encode`. It prints the final display and
logs off:

```sh
perl hipath_cli.pl --direct=192.0.2.10 --auth --quiet --encode='*9531994!OK31994!OK'
```

## Keys

Letters, digits, `*` and `#` are sent as typed, one key press per character.
Function keys start with `!` and can be mixed with ordinary input, for example
`31994!OK`. If a line contains anything else, nothing is sent.

| Input | Key |
| --- | --- |
| `!OK` | Confirm (check mark) |
| `!<` `!>` | Left and right arrows |
| `!MENU` | Menu |
| `!SP` | Speaker |
| `!F1` to `!F8` | Function keys |
| Empty line | Sends a keep-alive |
| `help` | Lists the keys |
| `quit` or `exit` | Logs off |

## Options

Choose one connection method and one login method.

| Option | Meaning |
| --- | --- |
| `--direct=HOST` | Connect over IP, port 7000. Use `HOST:PORT` for another port |
| `--terminal=NUMBER` | Call the system through a dialer |
| `--auth` | Log in with the factory default account |
| `--auth-as=LOGIN:HASH` | Log in with another account. `HASH` is the 16-byte password value from captured traffic, as 32 hex digits. It is not the plain password |

Optional, for both scripts:

| Option | Meaning |
| --- | --- |
| `--pin=DIGITS` | Remote access PIN, 1 to 6 digits |
| `--msn=NUMBER` | MSN (caller number) to use for an ISDN call |
| `--init=STRING` | Text appended to the modem init string |
| `--callback` | Ask the system to call back, then wait for the call |
| `--index=1..6` | Which of the system's stored callback numbers to use (default 1) |
| `--suffix=DIGITS` | Digits to add to the stored callback number |
| `--log=FILE` | Append status messages to a file |
| `--quiet` | Do not print status messages |

`hipath_cli.pl` only:

| Option | Meaning |
| --- | --- |
| `--encode=KEYS` | Press these keys, print the display and log off |
| `--heartbeat=COUNT` | Keep-alives to send while waiting for input, one every 4 seconds (default 20). Not available in native Windows Perl |
| `--debug` | Connect to `localhost:23` instead of the real target |

`hipath_log_collector.pl` only:

| Option | Meaning |
| --- | --- |
| `--writeto=FILE` | Write the event log to a file, or add new entries to an existing one |
| `--debug` | Print status messages |

Both scripts exit with 0 on success and 255 on failure.

## Collecting the event log

```sh
perl hipath_log_collector.pl --direct=192.0.2.10 --auth --writeto=pbx1.log
```

Each entry has a date, the raw system counter in hex, event and port codes, and
the event text. Entries are listed oldest first:

```text
Tue Oct 20 06:27:09 2009  33c81a04  1a0404  !card in service: d410d4d4200800000000
```

The log stores a counter, not dates. The script works out dates from clock entries
in the log and from the system clock reported at login, so they are in the
system's local time and only as accurate as its clock. Entries from before a
counter reset are marked `unknown` if nothing in the log dates them.

Running the script again with the same `--writeto` file adds only the new entries.

## Connecting through a dialer

`--terminal` needs a dialer: anything that offers a modem AT command prompt on a
TCP port, such as a router with ISDN or a Linux machine with a modem or ISDN card.

The original setup was a CentOS machine with a PCI ISDN card, isdn4linux
(which emulates modems on `/dev/ttyI0` and up) and remserial
1.4 (by Paul Davis, GPL) to expose a modem over TCP:

```sh
remserial -d -p 2662 -s "115200 raw" /dev/ttyI0 &
```

To check it, run `telnet DIALER 2662` and type `ATI1`. It should answer `OK`.

The connection to the dialer is not encrypted, and anyone who can reach the port
can place calls, so keep it on a trusted network.

Describe the dialer with environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `HIPATH_DIALER_HOST` | none, required | Dialer address |
| `HIPATH_DIALER_PORT` | `2662` | Dialer TCP port |
| `HIPATH_DIALER_AUTH` | `0` | Set to `1` if the dialer asks for a login |
| `HIPATH_DIALER_LOGIN` | empty | Dialer username |
| `HIPATH_DIALER_PASSWORD` | empty | Dialer password |
| `HIPATH_DIALER_INIT` | differs per script | Modem init string. The defaults suit isdn4linux, so try `ATZ` for other modems |

```sh
export HIPATH_DIALER_HOST=192.0.2.20

# Only if the dialer asks for a login
export HIPATH_DIALER_AUTH=1 HIPATH_DIALER_LOGIN=johndoe HIPATH_DIALER_PASSWORD=secret

# Analog line
perl hipath_cli.pl --terminal=2125551212 --auth

# ISDN line, system protected by a PIN
perl hipath_cli.pl --terminal=2125551212 --auth --msn=5551212 --pin=77777

# Same, but the system calls back on its first stored number plus "42"
perl hipath_cli.pl --terminal=2125551212 --auth --msn=5551212 --pin=77777 \
    --callback --index=1 --suffix=42
```

## Limitations

- How the password value is derived from a password is unknown, so other accounts
  need a captured value for `--auth-as`.
- The space, `+` and `-` keys are not supported, because their codes were never
  captured.
- The meaning of some display commands is unknown, and they are ignored.
- PINs and hashes given on the command line are visible to other users of the
  machine in the process list.

## Tests

```sh
prove t/
```

`t/scripts.t` runs both scripts against a simulated system on the local machine.
`t/failures.t` covers dialing, callback and lost connections with a simulated modem.

## License

[MIT](LICENSE)
