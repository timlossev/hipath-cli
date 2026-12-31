# HiPath 3000 remote administration protocol

These notes come from traffic captured in 2010 between the HiPath Manager
software and a HiPath 3800 (firmware `HE645P.00.046`). They are incomplete, and
anything marked "probably" is a guess. All byte values are in hex.

The protocol runs over TCP port 7000, or over a modem or ISDN connection once
the call is up. Frames are the same in both cases, but the captured
ISDN traffic wraps each one as described in [ISDN framing](#isdn-framing).

## Frames

```text
TYPE  SUBTYPE  LENGTH  PAYLOAD
```

`LENGTH` is one byte and counts only the payload.

| Type | Used for |
| --- | --- |
| `21` (`!`) | Login and data transfer |
| `24` (`$`) | Admin phone session |
| `27` (`'`) | Seen when an event log download starts |

## ISDN framing

In the ISDN captures, each frame is wrapped in the style of older serial
protocols such as BSC:

```text
10 02  FRAME  10 03  CHECKSUM
```

- `10 02` (DLE STX) marks the start and `10 03` (DLE ETX) the end.
- Every `10` inside the frame is sent twice. The frame's own `LENGTH` byte does
  not count the extra bytes.
- The checksum is the sum of all bytes after `10 02`, up to and including `10 03`
  and with the doubled bytes counted twice, modulo 256.

For example, the disconnect frame `24 02 00` would be sent as follows, because
`24 + 02 + 00 + 10 + 03 = 39`:

```text
10 02  24 02 00  10 03  39
```

The checksum rule was worked out from nine captured login and callback requests.
Eight match exactly. The ninth matches if two PIN bytes missing from the capture
are restored. `FF` bytes also appear doubled in some of these captures, but they
count once in the length and the checksum, so the doubling probably comes from the
connection to the ISDN router and not from this protocol.

The TCP captures have no such wrapping. The scripts do not add it on dialed
connections either.

## Login

The client sends subtype `00`. After `10 00`, the payload is a list of fields,
each with a tag, a length and a value.

```text
21 00 2B  10 00
          04 03  FF FF FF             PIN
          0A 10  33 31 39 39 34 00..  login name, padded with 00 to 16 bytes
          0B 10  <16 bytes>           password value
```

- **PIN:** two digits per byte, padded with `F` to three bytes. `77777` is
  `77 77 7F`, and `FF FF FF` means no PIN.
- **Password value:** always 16 bytes. How it is derived from the password is not
  known. The same value was accepted in every captured session, so the scripts
  simply replay it.

The reply has subtype `01`. Field `02 01` holds the result: `00` for success,
`01` for a refused login. On success, field `03 10` holds the firmware
version and field `0F 06` the system clock as year, month, day, hour, minute and
second, one byte each (`0A 07 0D 12 38 04` is 13 July 2010, 18:56:04).

```text
21 01 03  02 01 01      login refused
```

### Callback request

To ask for a callback, two fields go between the PIN and the login name, and the
frame length becomes `40`:

```text
07 0D  <index> <12 bytes>     suffix digits as ASCII, padded with FF
08 04  <index> <PIN>
```

`index` is 0 to 5, for callback numbers 1 to 6. After the request the client hangs
up, waits for the call and logs in normally.

## Admin phone session

Session frames are type `24`, subtype `03`, and the payload starts with `64`.

| Client sends | Meaning |
| --- | --- |
| `21 03 05 7E 62 7E 00 01` | Sent after login, before opening the session |
| `24 03 03 64 00 00` | Open session |
| `24 03 12 64 02 0F 46 00 00 00 00 00 00 00 00 00 00 00 09 00 00` | Terminal settings |
| `24 03 03 64 01 05` | Keep-alive |
| `24 03 05 64 02 02 xx yy` | Key press |
| `24 03 03 64 04 00` | Close session |
| `24 02 00` | Disconnect |

### Key codes

| Key | `xx yy` |
| --- | --- |
| `0` to `9` | `40 80` to `40 89` |
| `*` | `40 4B` |
| `#` | `40 4C` |
| Left, right | `40 4F`, `40 50` |
| OK | `40 51` |
| Menu | `40 52` |
| Speaker | `40 55` |
| F1 to F8 | `40 56` to `40 5D` |
| Letter | `43` followed by the ASCII character |

`hipath_cli.pl` sends digits in the letter form (`43 35` for `5`). The system
accepts that too.

### Display updates

```text
24 03 LENGTH  64 08 LENGTH  OPCODE  ARGUMENTS
```

| Opcode | Meaning |
| --- | --- |
| `43` (`C`) | Write text: row, column, field width (probably), then the characters |
| `40` (`@`) | Probably cursor control |
| `44` (`D`) | Probably clears the display |
| `45` (`E`) | Probably clears part of a line: row, column, count |

Other opcodes appear (`41`, `48`, `49`, `4A`, `4B`, `4C`, `53`, `54`, `5B`,
`5C`) and their meaning is unknown. The display has 8 rows of 24 characters.

For example, this writes ` System` on the first row:

```text
24 03 0E 64 08 0B  43 00 10 00  20 53 79 73 74 65 6D
```

German characters use control codes. The scripts map `05` to ä, `06` to ß,
`07` to ü and `08` to ö.

## Event log

After login, the client sends a fixed series of requests (see
`hipath_log_collector.pl`), then repeats this frame to fetch each block:

```text
21 03 05 00 42 FF 01 01
```

Data blocks start with `21 03 F4 20 50 hh F0`, and a frame `21 03 04 20 56 hh 00`
marks the end. `hh` differs between sessions and is probably a session number.
The byte after `hh` is the length of the data that follows.

Joined together, the data is a 4-byte record count followed by 52-byte records:

| Offset | Length | Content |
| --- | --- | --- |
| 0 | 4 | System counter in 1/100 s, most significant byte first |
| 4 | 2 | Event code |
| 6 | 2 | Port, padded with `FF` |
| 8 | 1 | Unknown, perhaps an event class |
| 9 | 43 | Event text, padded with `00` |

The first record is a header with the firmware version, and its counter is the
time of the download. The records form a ring: the count includes the header and
marks the newest record. Any records after that point are older than the rest.

The counter is not a date, and it wraps after about 497 days. To get dates, match
the header's counter with the clock from the login reply, or use entries that pair
a counter value with the clock:

```text
--- d29d4c0a -> 16:35:50 --- 24.08.10 ---
```
