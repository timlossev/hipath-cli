# Dialing, callback and failure handling, against a fake modem and system.
use strict;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Test::More;

BEGIN { eval { require Net::Telnet; 1 } or plan skip_all => "Net::Telnet not installed" }
plan skip_all => "needs fork" if $^O eq "MSWin32";

my $dir = tempdir(CLEANUP => 1);
my $OK  = "!\x01\x03\x02\x01\0";
my $LOGOFF = qr/\$\x03\x03d\x04\0\$\x02\0/;
my (%exit, @jobs);

sub slurp { open my $fh, "<:raw", "$dir/$_[0]" or return ""; local $/; return scalar <$fh> }

# $serve gets the client socket and a function that reads and records bytes.
sub start {
	my ($name, $script, $serve, $dialer, @args) = @_;
	my $server = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 1) or die $!;
	my $fake = fork;
	die $! unless defined $fake;
	if (!$fake) {
		alarm 55;
		open my $wire, ">:raw", "$dir/$name.wire" or die $!;
		my $client = $server->accept;
		$serve->($client, sub {
			sysread $client, my $bytes, 4096 or return;
			syswrite $wire, $bytes;
			return $bytes;
		});
		require POSIX;
		POSIX::_exit(0);
	}
	my $pid = fork;
	die $! unless defined $pid;
	if (!$pid) {
		$ENV{HIPATH_DIALER_HOST} = "127.0.0.1";
		$ENV{HIPATH_DIALER_PORT} = $server->sockport;
		open STDIN,  "<", "/dev/null"      or die $!;
		open STDOUT, ">", "$dir/$name.out" or die $!;
		open STDERR, ">", "$dir/$name.err" or die $!;
		exec $^X, (map { "-I$_" } @INC), "$FindBin::Bin/../$script", "--auth",
			$dialer ? "--terminal=5551212" : "--direct=127.0.0.1:" . $server->sockport, @args;
	}
	push @jobs, [ $name, $pid, $fake ];
	return $pid;
}

# A modem that reaches the system. Lines are only commands while on hook.
sub modem {
	my $callback = shift;
	return sub {
		my ($client, $read) = @_;
		my ($online, $pending) = (0, "");
		while (defined(my $bytes = $read->())) {
			if ($online) {
				if ($bytes eq "+++") {
					$online = 0;
					syswrite $client, "\r\nOK\r\n";
				} elsif ($bytes =~ /^!\0/) {
					syswrite $client, $OK;
				}
				next;
			}
			$pending .= $bytes;
			while ($pending =~ s/^([^\n]*)\n//) {
				my $command = $1;
				if ($command =~ /^AT(?:DT|A$)/) {
					$online = 1;
					syswrite $client, "\r\nCONNECT 64000\r\n";
				} else {
					syswrite $client, "\r\nOK\r\n";
					if ($callback && $command eq "ATH0") {
						sleep 3;
						syswrite $client, "\r\nRING\r\n";
						$callback = 0;
					}
				}
			}
		}
	};
}

start("dial", "hipath_cli.pl", modem(0), 1, "--encode=*", "--msn=5551212");
start("callback", "hipath_cli.pl", modem(1), 1, "--encode=*", "--callback", "--index=2", "--suffix=42");

# Answers the login, then nothing.
my $silent = sub {
	my ($client, $read) = @_;
	while (defined(my $bytes = $read->())) { syswrite $client, $OK if $bytes =~ /^!\0/ }
};
start("silent", "hipath_log_collector.pl", $silent, 0);
my $interrupted = start("interrupt", "hipath_log_collector.pl", $silent, 0);

# Closes the connection right after login.
start("closed", "hipath_cli.pl", sub { my ($c, $read) = @_; $read->(); syswrite $c, $OK; close $c }, 0, "--encode=*");

# Splits the modem's message between two packets.
start("carrier", "hipath_cli.pl", sub {
	my ($c, $read) = @_;
	$read->();
	syswrite $c, $OK;
	$read->() for 1 .. 3;
	syswrite $c, "\r\nNO CAR";
	select undef, undef, undef, .5;
	syswrite $c, "RIER\r\n";
	1 while defined $read->();
}, 0, "--encode=*");

# Replies to the setup requests at once, but needs 4 seconds for each block.
start("slow", "hipath_log_collector.pl", sub {
	my ($c, $read) = @_;
	my @blocks = pack("N", 2) . pack("N H4 a2 C a43", 1, "1c06", "", 0, "--- APS ---")
		. pack "N H4 a2 C a43", 1, "1a04", "", 0, "!card in service";
	while (defined(my $bytes = $read->())) {
		if ($bytes =~ /^!\0/) {
			syswrite $c, $OK;
		} elsif ($bytes =~ /\0B\xFF/) {
			syswrite $c, "!\x03\x04 0\xF3\0";
			sleep 4;
			my $block = shift @blocks;
			syswrite $c, defined $block ? "!\x03" . chr(4 + length $block) . " P\xF3" . chr(length $block) . $block
				: "!\x03\x04 V\xF3\0";
		}
	}
}, 0);

sleep 5;
kill INT => $interrupted;
foreach my $job (@jobs) {
	my ($name, $pid, $fake) = @$job;
	waitpid $pid, 0;
	$exit{$name} = $? & 127 ? "signal " . ($? & 127) : $? >> 8;
	waitpid $fake, 0;
}

is $exit{$_}, 0, "$_ exit code" or diag slurp("$_.err") foreach qw(dial callback slow);
is $exit{$_}, 255, "$_ exit code" or diag slurp("$_.err") foreach qw(silent interrupt closed carrier);

like slurp("dial.wire"), qr/AT&E5551212\n.*ATDT5551212\n!\0\+/s, "MSN, dial, login";
like slurp("dial.wire"), qr/$LOGOFF\+\+\+ATH0\n\z/, "logs off and hangs up";
like slurp("callback.wire"), qr/ATDT5551212\n!\0\@.{7}\x07\x0D\x0142\xFF.*$LOGOFF\+\+\+ATH0\nATA\n!\0\+.*\@K$LOGOFF\+\+\+ATH0\n\z/s,
	"requests callback, hangs up, answers, logs in";

like slurp("$_.wire"), qr/$LOGOFF\z/, "logs off after: $_" foreach qw(silent interrupt);
like slurp("carrier.err"), qr/Lost carrier/, "split NO CARRIER noticed";
like slurp("closed.err"), qr/ERROR: Connection/, "closed connection reported";
my $requests = () = slurp("slow.wire") =~ /\0B\xFF/g;
is $requests, 2, "slow blocks are requested once each";

done_testing;
