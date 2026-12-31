use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use Time::Local qw(timegm);
use HiPath::Protocol qw(frame login_frame encode_pin parse_credentials key_frames
	extract_frames parse_login_reply new_screen update_screen render_screen
	parse_log date_log new_entries);

sub hex_of { return uc join " ", unpack "(H2)*", shift }

# PINs. The expected values for 77, 7777 and 77777 come from captures.
my %pin = ("" => "FF FF FF", 77 => "77 FF FF", 7777 => "77 77 FF", 77777 => "77 77 7F",
	123456 => "12 34 56", 0 => "0F FF FF", "0000" => "00 00 FF");
is hex_of(encode_pin($_)), $pin{$_}, "PIN '$_'" foreach sort keys %pin;
ok !eval { encode_pin($_); 1 }, "PIN '$_' rejected" foreach "abc", "12a", "1234567", "77\n";

# Login
my ($login, $hash) = parse_credentials("johndoe:" . "3A" x 16);
is $hash, ":" x 16, "hex hash";
is_deeply [ parse_credentials("johndoe:" . ":" x 16) ], [ "johndoe", ":" x 16 ], "raw hash with colons";
my $normal = login_frame(login => $login, hash => $hash);
is hex_of(substr $normal, 0, 12), "21 00 2B 10 00 04 03 FF FF FF 0A 10", "login header";
is length $normal, 3 + 0x2B, "login length";
my $callback = login_frame(login => $login, hash => $hash, pin => 77777,
	callback => { index => 2, suffix => 42 });
is hex_of(substr $callback, 0, 33), "21 00 40 10 00 04 03 77 77 7F 07 0D 01 34 32"
	. " FF" x 10 . " 08 04 01 77 77 7F 0A 10", "callback request";
is length $callback, 3 + 0x40, "callback length";
ok !eval { login_frame(login => $login, hash => $hash, callback => { index => 16 }); 1 }, "bad index";

# Keys
sub keys_of { return join " ", map { hex_of(substr $_, 6) } key_frames(shift) }
is hex_of((key_frames("*"))[0]), "24 03 05 64 02 02 40 4B", "key frame";
is keys_of("*95"), "40 4B 43 39 43 35", "several keys";
is keys_of("1!ok!<!>#"), "43 31 40 51 40 4F 40 50 40 4C", "function keys";
is keys_of("!MENU!SP!F1!F7!F8"), "40 52 40 55 40 56 40 5C 40 5D", "more function keys";
ok !eval { key_frames($_); 1 }, "'$_' rejected" foreach "1 2", "+", "!F9", "!";

# Frames
my $buffer = "\r\nCONNECT\r\n" . frame("\$", 3, "d\x0A\0") . "\$\x03\x05d";
my ($frames, $junk) = extract_frames(\$buffer);
is scalar @$frames, 1, "one complete frame";
is $junk, "\r\nCONNECT\r\n", "modem text separated";
is $buffer, "\$\x03\x05d", "partial frame kept";

# Login reply
my $reply = parse_login_reply({ type => "!", subtype => 1,
	payload => "\x02\x01\0\x03\x05HE\0\x07X\x0F\x06\x0A\x08\x11\x0C\x22\x38" });
is $reply->{ok}, 1, "accepted";
is $reply->{firmware}, "HEX", "firmware";
is $reply->{clock}, timegm(56, 34, 12, 17, 7, 2010), "system clock";
is parse_login_reply({ type => "!", subtype => 1, payload => "\x02\x01\x01" })->{ok}, 0, "refused";

# Display
my $screen = new_screen();
sub show { update_screen($screen, { type => "\$", subtype => 3, payload => "d\x08" . chr(length $_[0]) . $_[0] }) }
show("C\x07\0\x18old");
show("D");
show("C\0\x10\0 System");
show("C\x02\0\x18 11 Geb\x07hren");
show("C\x01\0\x0FKennwort: ");
show("C\x01\x0A\0*");
show("C\x09\0\0off screen");
my @rows = split /\n/, render_screen($screen);
is $rows[1], "|" . " " x 16 . " System |", "text at a column";
is $rows[2], "|Kennwort: *" . " " x 13 . "|", "two writes on one row";
is $rows[3], "| 11 Geb\xFChren" . " " x 12 . "|", "umlaut takes one cell";
is $rows[8], "|" . " " x 24 . "|", "cleared";
is scalar @rows, 10, "still 8 rows";

# Event log
sub record { return pack "N H4 a2 C a43", @_ }
my $anchor = "--- 000186a0 -> 10:00:00 --- 17.08.10 ---";
my $log = pack("N", 4)
	. record(400_000, "1c06", "\xFF\xFF", 0x61, "--- APS: TEST ---")
	. record(200_000, "1a04", "\x0B\xFF", 0x84, "!card in service: 01")
	. record(300_000, "2000", "\xFF\xFF", 0x01, "!Configuration link up: 01")
	. record(390_000, "2000", "\xFF\xFF", 0x01, "!Configuration link up: 02")
	. record(50_000,  "1018", "\xFF\xFF", 0x61, "Idle Arrived")
	. record(100_000, "1c06", "\xFF\xFF", 0x61, $anchor);
my ($entries, $header) = parse_log($log);
is_deeply [ map { $_->{ticks} } @$entries ], [ 50_000, 100_000, 200_000, 300_000, 390_000 ], "oldest first";
is $entries->[2]{args}, "1a040b", "port";
date_log($entries, $header, undef);
my $ten = timegm(0, 0, 10, 17, 7, 2010);
is_deeply [ map { $_->{time} - $ten } @$entries ], [ -500, 0, 1000, 2000, 2900 ], "dates from a clock entry";

my @reset = map { { ticks => $_->[0], text => $_->[1] } }
	[ 900_000, "a" ], [ 0, "RESTARTED: manual reload" ], [ 1000, "b" ];
date_log(\@reset, { ticks => 2000 }, $ten);
is $reset[0]{time}, undef, "unknown before a counter reset";
is $reset[2]{time}, $ten - 10, "date from the system clock";

my @wrap = map { { ticks => $_, text => "x" } } 2**32 - 1000, 1000;
date_log(\@wrap, { ticks => 1000 }, $ten);
ok abs($ten - 20 - $wrap[0]{time}) <= 1, "counter wrap";

is new_entries([], [qw(a b)]), 0, "nothing saved";
is new_entries([qw(a b)], [qw(a b c)]), 2, "appends";
is new_entries([qw(a b c)], [qw(b c d)]), 2, "log rotated";
is new_entries([qw(a r b r)], [qw(a r b r r)]), 4, "repeated entry";
is new_entries([qw(x)], [qw(a b)]), 0, "no overlap";
is new_entries([qw(x r)], [qw(r y r)]), 1, "ambiguous repeat loses nothing";
is new_entries([qw(a b)], [qw(a b)]), 2, "nothing new";

done_testing;
