# Runs both scripts against a fake system on this machine.
use strict;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Test::More;

BEGIN { eval { require Net::Telnet; 1 } or plan skip_all => "Net::Telnet not installed" }
plan skip_all => "needs fork" if $^O eq "MSWin32";

my $dir = tempdir(CLEANUP => 1);
my $OK  = "!\x01\x16\x02\x01\0\x03\x09HE645P.00\x0F\x06\x0A\x08\x11\x0A\0\0";

sub screen { return "\$\x03" . chr(7 + length $_[0]) . "d\x08" . chr(4 + length $_[0]) . "C\0\0\x18$_[0]" }

# Starts a server that answers with $answer->($bytes). Returns its port and pid.
sub fake {
	my ($name, $answer) = @_;
	my $server = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 1) or die $!;
	my $pid = fork;
	die $! unless defined $pid;
	if (!$pid) {
		alarm 40;
		open my $wire, ">:raw", "$dir/$name.wire" or die $!;
		my $client = $server->accept;
		while (sysread $client, my $bytes, 4096) {
			syswrite $wire, $bytes;
			my $reply = $answer->($bytes);
			syswrite $client, $reply if defined $reply;
		}
		require POSIX;
		POSIX::_exit(0);
	}
	return ($server->sockport, $pid);
}

sub slurp { open my $fh, "<:raw", "$dir/$_[0]" or return ""; local $/; return scalar <$fh> }

# Starts a script against a fake system, without waiting for it.
my @jobs;
sub start {
	my ($name, $script, $input, $answer, @args) = @_;
	my ($port, $server) = fake($name, $answer);
	open my $in, ">", "$dir/$name.in" or die $!;
	print $in $input;
	close $in;
	my $pid = fork;
	die $! unless defined $pid;
	if (!$pid) {
		open STDIN,  "<", "$dir/$name.in"  or die $!;
		open STDOUT, ">", "$dir/$name.out" or die $!;
		open STDERR, ">", "$dir/$name.err" or die $!;
		exec $^X, (map { "-I$_" } @INC), "$FindBin::Bin/../$script", "--direct=127.0.0.1:$port", @args;
	}
	push @jobs, [ $name, $pid, $server ];
}

my %exit;
sub finish {
	foreach my $job (splice @jobs) {
		my ($name, $pid, $server) = @$job;
		waitpid $pid, 0;
		$exit{$name} = $? >> 8;
		waitpid $server, 0;
	}
}

my $phone = sub {
	return $OK if $_[0] =~ /^!\0/;
	return screen("Menu") if $_[0] =~ /\$\x03\x05d/;
	return;
};

sub record { return pack "N H4 a2 C a43", @_ }
my @records = (
	record(100_000, "1c06", "\xFF\xFF", 0x61, "--- APS: TEST ---"),
	record(40_000,  "1a04", "\x0B\xFF", 0x84, "!card in service: 01"),
	record(90_000,  "2000", "\xFF\xFF", 0x01, "!Configuration link up: 01"),
	record(95_000,  "2000", "\xFF\xFF", 0x01, "!Configuration link up: 02"),
);
sub pbx {
	my $data = pack("N", scalar @_) . join "", @_;
	my @blocks = unpack "(a100)*", $data;
	return sub {
		return $OK if $_[0] =~ /^!\0/;
		return unless $_[0] =~ /\0B\xFF/;
		my $block = shift @blocks;
		return "!\x03\x04 V\xF3\0" unless defined $block;
		return "!\x03" . chr(4 + length $block) . " P\xF3" . chr(length $block) . $block;
	};
}

start("batch", "hipath_cli.pl", "", $phone, "--auth", "--encode=*95");
start("typed", "hipath_cli.pl", "31994!OK\n+\nhelp\n", $phone, "--auth", "--quiet", "--pin=77");
start("refused", "hipath_cli.pl", "", sub { "!\x01\x03\x02\x01\x01" }, "--auth", "--encode=1");
start("log", "hipath_log_collector.pl", "", pbx(@records[ 0 .. 2 ]), "--auth", "--writeto=$dir/pbx.log");
finish();
start("log2", "hipath_log_collector.pl", "", pbx(@records), "--auth", "--writeto=$dir/pbx.log");
finish();

is $exit{$_}, 0, "$_ exit code" or diag slurp("$_.err") foreach qw(batch typed log log2);

like slurp("batch.wire"), qr/\@K\$\x03\x05d\x02\x02C9\$\x03\x05d\x02\x02C5\$\x03\x03d\x04\0\$\x02\0\z/, "all keys sent, then logoff";
like slurp("batch.out"), qr/^\|Menu {20}\|$/m, "screen printed";

like slurp("typed.wire"), qr/^!\0\+\x10\0\x04\x03\x77\xFF\xFF/, "PIN sent";
like slurp("typed.wire"), qr/C4\$\x03\x05d\x02\x02\@Q\$\x03\x03d\x04/, "nothing sent for a bad key, logs off at end of input";
like slurp("typed.out"), qr/Cannot send '\+'/, "bad key reported";
is slurp("typed.err"), "", "--quiet";

is $exit{refused}, 255, "refused login fails";
like slurp("refused.err"), qr/Login refused/, "refused login reported";

my @saved = split /\n/, slurp("pbx.log");
is scalar @saved, 3, "second run appended only the new entry";
like $saved[0], qr/^Tue Aug 17 09:50:0\d 2010\t00009c40\t1a040b +\t!card in service: 01$/, "entry dated from the system clock";
like $saved[2], qr/link up: 02$/, "new entry last";

done_testing;
