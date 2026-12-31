#!/usr/bin/perl

# Downloads the event log of a HiPath 3000. See README.md.

use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use Getopt::Long;
use HiPath::Protocol qw(frame parse_log date_log new_entries);
use HiPath::Session;

my $MAX_BLOCKS   = 500;
my $MAX_TIMEOUTS = 3;

my %opt = (init_default => "ATZE0");
my $parsed = GetOptions(\%opt, HiPath::Session::option_spec(), "writeto=s", "help");
$opt{quiet} = 1 unless $opt{debug};

# Turn Ctrl-C into an error, so the session is closed properly.
$SIG{INT} = $SIG{TERM} = sub { die "Interrupted\n" };

my $session;
my $ok = eval {
	$session = $parsed && !$opt{help} ? HiPath::Session->new(%opt) : undef;
	usage($opt{help} ? 0 : 255) unless $session;

	my $reply = $session->connect;
	my $login_time = time;
	open_log($session);
	my $now = defined $reply->{clock} ? $reply->{clock} + time - $login_time : undef;
	my $data = download($session);
	$session->disconnect;

	my ($entries, $header) = parse_log($data);
	date_log($entries, $header, $now);
	print "Date\t\t\t\tSystem Time\tArguments\tEvent\n", "-" x 100, "\n";
	print format_entry($_) foreach @$entries;
	save($session, $opt{writeto}, $entries) if defined $opt{writeto};
	1;
};
if (!$ok) {
	print STDERR "ERROR: $@";
	eval { $session->disconnect } if $session;
	exit 255;
}
exit 0;

sub usage {
	my $code = shift;
	print "Usage: $0 --direct=HOST|--terminal=NUMBER --auth|--auth-as=LOGIN:HASH [options]\n\n";
	print HiPath::Session::common_help();
	print <<'HELP';
  --writeto=FILE        write the event log to a file, or add new entries to it
  --debug               print status messages
HELP
	exit $code;
}

# Request sequence replayed from a capture. The meaning of each step is unknown.
sub open_log {
	my $session = shift;
	$session->status("Requesting the event log");
	$session->send(
		frame("'", 3, "\x03\xFF\x00E\xFF\xFF\x01\x01"),
		frame("'", 3, "\x04\x80\x00E\xFF\xFF\x00"),
		frame("!", 3, "~\x01~\x00\x00"),
		frame("!", 3, "\x00\x04\xFF\x02\x00\xFF"),
		frame("!", 3, "\x00`\xFF\x01\x01"),
		frame("!", 3, "\x00\x04\xFF\x02\x01\xD2"),
		frame("!", 3, "\x00\"\xFF\x07\x01\xE9\x00\x00\xFF\xFF\x00"),
		frame("!", 3, "\x00`\xFF\x01\x01"),
		frame("!", 3, "\x00\x02\xFF\x033\xE9\x00"),
		frame("!", 3, "\x00 \xFF\x09\x01\xDEg\x0C\x01\xDF.\xF0\x00"),
		frame("!", 3, "\x00\@\xFF\x01\x01"),
	);
}

sub download {
	my $session = shift;
	my ($data, $blocks, $timeouts) = ("", 0, 0);
	while (1) {
		$session->send(frame("!", 3, "\x00B\xFF\x01\x01"));
		my ($got, $end);
		$session->wait_for(sub {
			my $f = shift;
			return 0 unless $f->{type} eq "!" && $f->{payload} =~ /\A ([PV])/;
			return $end = 1 if $1 eq "V";
			$data .= substr $f->{payload}, 4, ord substr $f->{payload}, 3, 1;
			return $got = 1;
		});
		last if $end;
		if ($got) {
			$blocks++;
			$timeouts = 0;
			# Some systems send empty blocks instead of an end marker.
			last if $data =~ /\0{100}\z/;
			if ($blocks >= $MAX_BLOCKS) {
				warn "Stopped after $MAX_BLOCKS blocks, the log may be incomplete\n";
				last;
			}
		} elsif (++$timeouts > $MAX_TIMEOUTS) {
			die "The system stopped answering\n";
		}
	}
	die "The system sent no log data\n" unless $blocks;
	$session->status(length($data) . " bytes received");
	return $data;
}

sub format_entry {
	my $e = shift;
	my $date = defined $e->{time} ? scalar gmtime $e->{time} : sprintf "%-24s", "unknown";
	return sprintf "%s\t%08x\t%-10s\t%s\n", $date, @$e{qw(ticks args text)};
}

# Everything but the date, which can differ between downloads.
sub entry_key { return join "\t", map { s/\s+\z//r } (split /\t/, shift, 4)[ 1 .. 3 ] }

sub save {
	my ($session, $file, $entries) = @_;
	my @lines = map { format_entry($_) } @$entries;
	my @saved;
	if (-e $file) {
		open my $in, "<", $file or die "Cannot read $file: $!\n";
		@saved = map { entry_key($_) } grep { /\A[^\t]*\t[0-9a-f]{8}\t[^\t]*\t/ } <$in>;
		close $in;
	}
	my $start = new_entries(\@saved, [ map { entry_key($_) } @lines ]);
	open my $out, ">>", $file or die "Cannot write to $file: $!\n";
	print $out @lines[ $start .. $#lines ];
	close $out or die "Cannot write to $file: $!\n";
	$session->status(@lines - $start . " new entries written to $file");
}
