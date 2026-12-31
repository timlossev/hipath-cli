package HiPath::Protocol;

# Pure encoding and decoding, no I/O. See docs/PROTOCOL.md for the format.

use strict;
use warnings;
use Exporter 'import';
use Time::Local qw(timegm);

our @EXPORT_OK = qw(
	frame login_frame encode_pin parse_credentials key_frames
	extract_frames parse_login_reply
	new_screen update_screen render_screen
	parse_log date_log new_entries
);

use constant { ROWS => 8, COLS => 24, RECORD_SIZE => 52 };

my %KEY = (
	'*' => 0x4B, '#' => 0x4C, '<' => 0x4F, '>' => 0x50,
	OK  => 0x51, MENU => 0x52, SP => 0x55,
	map { ("F$_" => 0x55 + $_) } 1 .. 8,
);

################################################################################
# Sending
################################################################################

sub frame {
	my ($type, $subtype, $payload) = @_;
	return $type . chr($subtype) . chr(length $payload) . $payload;
}

# Two digits per byte, padded with F to three bytes. No PIN is FF FF FF.
sub encode_pin {
	my $pin = shift;
	$pin = "" unless defined $pin;
	die "PIN must be 1 to 6 digits\n" unless $pin =~ /\A[0-9]{0,6}\z/;
	return pack "H6", $pin . "F" x (6 - length $pin);
}

# LOGIN:HASH, where HASH is 16 raw bytes or 32 hex digits.
sub parse_credentials {
	my ($login, $hash) = split /:/, shift, 2;
	die "Login name must be 1 to 16 characters\n"
		unless defined $login && length $login >= 1 && length $login <= 16;
	$hash = "" unless defined $hash;
	$hash = pack "H*", $hash if $hash =~ /\A[0-9a-fA-F]{32}\z/;
	die "Password hash must be 16 bytes, or 32 hex digits\n" unless length $hash == 16;
	return ($login, $hash);
}

# callback => { index => 1..6, suffix => digits } turns this into a callback request.
sub login_frame {
	my %a = @_;
	my $pin = encode_pin($a{pin});
	my $payload = "\x10\x00\x04\x03$pin";
	if (my $cb = $a{callback}) {
		my $index  = defined $cb->{index}  ? $cb->{index}  : 1;
		my $suffix = defined $cb->{suffix} ? $cb->{suffix} : "";
		die "Callback index must be 1 to 6\n"      unless $index =~ /\A[1-6]\z/;
		die "Callback suffix must be 1 to 12 digits\n" unless $suffix =~ /\A[0-9]{0,12}\z/;
		$payload .= "\x07\x0D" . chr($index - 1) . $suffix . "\xFF" x (12 - length $suffix);
		$payload .= "\x08\x04" . chr($index - 1) . $pin;
	}
	$payload .= "\x0A\x10" . pack("a16", $a{login}) . "\x0B\x10" . $a{hash};
	return frame("!", 0, $payload);
}

# Turns typed input such as "31994!OK" into one frame per key press.
sub key_frames {
	my $input = shift;
	my @frames;
	while ($input =~ /\G(?:!(OK|MENU|SP|F[1-8]|[<>])|([*#])|([A-Za-z0-9]))/gci) {
		my $key = defined $3 ? "C$3" : "@" . chr $KEY{ uc(defined $1 ? $1 : $2) };
		push @frames, frame("\$", 3, "d\x02\x02$key");
	}
	my $rest = substr $input, pos($input) || 0;
	die "Cannot send '$rest': not a known key\n" if length $rest;
	return @frames;
}

################################################################################
# Receiving
################################################################################

# Removes complete frames from the buffer. Returns the frames, and any bytes
# that were not part of one (modem messages, for example).
sub extract_frames {
	my $buffer = shift;
	my (@frames, $junk);
	$junk = "";
	while (length $$buffer) {
		if ($$buffer !~ /\A[!\$'](?:[\x00-\x03]|\z)/) {
			$junk .= substr $$buffer, 0, 1, "";
			next;
		}
		last if length $$buffer < 3;
		my $length = ord substr $$buffer, 2, 1;
		last if length $$buffer < 3 + $length;
		my $raw = substr $$buffer, 0, 3 + $length, "";
		push @frames, {
			type    => substr($raw, 0, 1),
			subtype => ord substr($raw, 1, 1),
			payload => substr($raw, 3),
		};
	}
	return (\@frames, $junk);
}

# Returns undef if the frame is not a login reply.
sub parse_login_reply {
	my $f = shift;
	return unless $f->{type} eq "!" && $f->{subtype} == 1;
	my ($p, %field) = ($f->{payload});
	while (length $p >= 2) {
		my ($tag, $length) = unpack "CC", $p;
		$field{$tag} = substr $p, 2, $length;
		$p = length $p > 2 + $length ? substr $p, 2 + $length : "";
	}
	my %reply = (ok => defined $field{2} && $field{2} eq "\x01" ? 0 : 1);
	if (defined $field{3}) {
		($reply{firmware} = $field{3}) =~ s/[^ -~]//g;
	}
	if (defined $field{15} && length $field{15} == 6) {
		my ($y, $mon, $d, $h, $m, $s) = unpack "C6", $field{15};
		$reply{clock} = eval { timegm($s, $m, $h, $d, $mon - 1, 2000 + $y) };
	}
	return \%reply;
}

################################################################################
# Display
################################################################################

sub new_screen { return [ map { [ (" ") x COLS ] } 1 .. ROWS ] }

sub put_text {
	my ($screen, $row, $col, $text) = @_;
	return if $row >= ROWS;
	foreach my $char (split //, $text) {
		last if $col >= COLS;
		$screen->[$row][ $col++ ] = $char;
	}
}

# Applies one session frame. Returns true if it changed the display.
sub update_screen {
	my ($screen, $f) = @_;
	return 0 unless $f->{type} eq "\$" && $f->{payload} =~ /\Ad\x08.(.)(.*)\z/s;
	my ($op, $args) = ($1, $2);
	if ($op eq "D") {
		@$screen = @{ new_screen() };
	} elsif ($op eq "E" && length $args >= 3) {
		my ($row, $col, $count) = unpack "CCC", $args;
		put_text($screen, $row, $col, " " x $count);
	} elsif ($op eq "C" && length $args >= 3) {
		my ($row, $col, $width, $text) = unpack "CCCa*", $args;
		$text =~ tr/\x05\x06\x07\x08\x7F/\xE4\xDF\xFC\xF6#/;
		$text =~ s/[^\x20-\x7E\xA0-\xFF]/ /g;
		put_text($screen, $row, $col, " " x $width);
		put_text($screen, $row, $col, $text);
	} else {
		return 0;
	}
	return 1;
}

sub render_screen {
	my $screen = shift;
	my $edge = "+" . "-" x COLS . "+\n";
	return $edge . join("", map { "|" . join("", @$_) . "|\n" } @$screen) . $edge;
}

################################################################################
# Event log
################################################################################

# The log is a record count followed by 52-byte records in a ring. The count
# includes the first record, a header, and marks the newest entry. Records after
# it, if any, are older. Returns the entries oldest first, and the header.
sub parse_log {
	my $data = shift;
	return ([], undef) if length $data < 4 + RECORD_SIZE;
	my $count = unpack "N", $data;
	my @records;
	for (my $at = 4; $at + RECORD_SIZE <= length $data; $at += RECORD_SIZE) {
		my ($ticks, $code, $port, $class, $text) =
			unpack "N H4 a2 C a43", substr $data, $at, RECORD_SIZE;
		$port =~ s/\xFF//g;
		$text =~ s/\0.*//s;
		$text =~ s/[^ -~]//g;
		$text =~ s/\s+\z//;
		push @records, { ticks => $ticks, args => $code . unpack("H*", $port), text => $text };
	}
	my $header = shift @records;
	my $newest = $count - 1;
	if ($newest > 0 && $newest < @records) {
		@records = (@records[ $newest .. $#records ], @records[ 0 .. $newest - 1 ]);
	}
	return ([ grep { length $_->{text} } @records ], $header);
}

# Sets {time} on each entry that can be dated. The counter alone is not a date,
# so this uses the clock entries in the log and, for the newest stretch, the
# system clock at download ($now, matching the header's counter).
sub date_log {
	my ($entries, $header, $now) = @_;
	my @all = @$entries;
	push @all, { ticks => $header->{ticks}, text => "", clock => $now }
		if $header && defined $now;

	my ($wrap, $previous, @stretches) = (0);
	foreach my $e (@all) {
		if (!defined $previous) {
			push @stretches, [];
		} elsif ($e->{ticks} + 6000 < $previous) {
			# The counter wrapped if it fell by most of its range, else it was reset.
			if ($previous - $e->{ticks} > 2**31 && $e->{text} !~ /^RESTARTED/) {
				$wrap += 2**32;
			} else {
				$wrap = 0;
				push @stretches, [];
			}
		}
		$previous = $e->{ticks};
		$e->{seconds} = int(($wrap + $e->{ticks}) / 100);
		if ($e->{text} =~ /^--- ([0-9a-f]{8}) -> (\d+):(\d+):(\d+) --- (\d+)\.(\d+)\.(\d+)/) {
			my $clock = eval { timegm($4, $3, $2, $5, $6 - 1, 2000 + $7) };
			$e->{clock} = $clock if defined $clock;
		}
		push @{ $stretches[-1] }, $e;
	}

	foreach my $stretch (@stretches) {
		my ($first) = grep { defined $_->{clock} } @$stretch;
		next unless $first;
		my $base = $first->{clock} - $first->{seconds};
		foreach my $e (@$stretch) {
			$base = $e->{clock} - $e->{seconds} if defined $e->{clock};
			$e->{time} = $base + $e->{seconds};
		}
	}
	return $entries;
}

# Given the keys already saved and the keys just downloaded, both oldest first,
# returns the position of the first new one.
sub new_entries {
	my ($saved, $new) = @_;
	return 0 unless @$saved;
	my ($best, $start) = (0, 0);
	foreach my $i (0 .. $#$new) {
		my $run = 0;
		$run++ while $run <= $i && $run < @$saved && $new->[ $i - $run ] eq $saved->[ -1 - $run ];
		($best, $start) = ($run, $i + 1) if $run > 0 && $run >= $best;
	}
	return $start;
}

1;
