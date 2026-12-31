#!/usr/bin/perl

# Interactive admin phone session on a HiPath 3000. See README.md.

use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use Getopt::Long;
use IO::Select;
use HiPath::Protocol qw(frame key_frames new_screen update_screen render_screen);
use HiPath::Session;

my $KEEP_ALIVE_SECONDS = 4;

$| = 1;
binmode STDOUT, ":encoding(UTF-8)";

my %opt = (heartbeat => 20, init_default => "ATZS10.3=1S10.0=1");
my $parsed = GetOptions(\%opt, HiPath::Session::option_spec(), "encode=s", "heartbeat=i", "help");

# --debug talks to a listener on this machine instead of the real system.
if ($opt{debug}) {
	delete $opt{terminal};
	$opt{direct} = "localhost:23";
}

# Turn Ctrl-C into an error, so the session is closed properly.
$SIG{INT} = $SIG{TERM} = sub { die "Interrupted\n" };

my $session;
my $ok = eval {
	$session = $parsed && !$opt{help} ? HiPath::Session->new(%opt) : undef;
	usage($opt{help} ? 0 : 255) unless $session;
	my @batch = defined $opt{encode} ? key_frames($opt{encode}) : ();
	die "--encode needs at least one key\n" if defined $opt{encode} && !@batch;
	$session->connect;
	run($session, @batch);
	$session->disconnect;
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
  --encode=KEYS         press these keys, print the screen and log off
  --heartbeat=COUNT     keep-alives to send while waiting for input, one every
                        4 seconds, 20 by default
  --debug               connect to localhost:23 instead of the real system
HELP
	exit $code;
}

sub key_help {
	print <<'HELP';
Type letters, digits, * and # as they are. *95 opens the admin menu.
Function keys can be mixed in, as in 31994!OK

  !OK          confirm
  !< and !>    left and right
  !MENU        menu
  !SP          speaker
  !F1 to !F8   function keys
  quit         log off
HELP
}

sub run {
	my ($session, @batch) = @_;
	my $screen = new_screen();
	my $refresh = sub {
		$session->read_frames(sub { update_screen($screen, shift); 0 }, @_);
	};

	$session->start_phone;
	$session->send(frame("\$", 3, "d\x02\x0FF" . "\0" x 11 . "\x09\0\0"));
	$session->keep_alive;
	$refresh->();

	if (@batch) {
		$session->send(@batch);
		$refresh->();
		print render_screen($screen);
		return;
	}

	print render_screen($screen);
	while (1) {
		print "HIPATH [" . $session->name . "]> ";
		my $line = read_line($session, $refresh);
		last if !defined $line || $line =~ /\A(?:quit|exit)\z/;
		if ($line eq "help") {
			key_help();
			next;
		}
		if ($line eq "") {
			$session->keep_alive;
		} else {
			my @frames = eval { key_frames($line) };
			if ($@) {
				print $@;
				next;
			}
			$session->send(@frames);
		}
		$refresh->();
		print render_screen($screen);
	}
}

# Reads a line from the user, sending keep-alives while waiting.
my $typed;
sub read_line {
	my ($session, $refresh) = @_;
	$typed = "" unless defined $typed;

	# select() only works on sockets in native Windows Perl.
	if ($^O eq "MSWin32") {
		my $line = <STDIN>;
		$line =~ s/\r?\n\z// if defined $line;
		return $line;
	}

	my $input = IO::Select->new(\*STDIN);
	my $sent = 0;
	while ($typed !~ /\n/) {
		if ($input->can_read($sent < $opt{heartbeat} ? $KEEP_ALIVE_SECONDS : undef)) {
			next if sysread STDIN, $typed, 4096, length $typed;
			return undef if $typed eq "";
			$typed .= "\n";
		} elsif ($sent < $opt{heartbeat}) {
			$session->keep_alive;
			$refresh->(0);
			$sent++;
		}
	}
	$typed =~ s/\A([^\n]*)\n//;
	(my $line = $1) =~ s/\r\z//;
	return $line;
}
