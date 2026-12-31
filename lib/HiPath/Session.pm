package HiPath::Session;

# Connection, dialing and login shared by both scripts. Errors are thrown with die.

use strict;
use warnings;
use Net::Telnet;
use HiPath::Protocol qw(frame login_frame parse_credentials extract_frames parse_login_reply);

# Factory default engineering account. The value is replayed from a capture.
my $DEFAULT_CREDENTIALS = "31994:ED553B52568805C79AD330D7F6B9D0F3";

my $DIAL_TIMEOUT  = 45;
my $DIAL_ATTEMPTS = 3;
my $REPLY_TIMEOUT = 5;

# Options common to both scripts, for GetOptions.
sub option_spec {
	return qw(auth auth-as=s terminal=s direct=s log=s debug quiet
		callback index=s suffix=s msn=s pin=s init=s);
}

sub common_help {
	return <<'HELP';
Connection, pick one:
  --direct=HOST[:PORT]  connect over IP, port 7000 by default
  --terminal=NUMBER     call through the dialer set in HIPATH_DIALER_HOST

Login, pick one:
  --auth                use the factory default engineering account
  --auth-as=LOGIN:HASH  use another account. HASH is the 16-byte password value
                        from captured traffic, as 32 hex digits

Optional:
  --pin=DIGITS          remote access PIN, 1 to 6 digits
  --msn=NUMBER          MSN to use for an ISDN call
  --init=STRING         text to append to the modem init string
  --callback            ask the system to call back, and wait for the call
  --index=1..6          stored callback number to use, 1 by default
  --suffix=DIGITS       digits to add to the stored callback number
  --log=FILE            append status messages to a file
  --quiet               do not print status messages
HELP
}

# Returns undef if a mandatory option is missing.
sub new {
	my ($class, %opt) = @_;
	return unless defined $opt{terminal} || defined $opt{direct};
	return unless $opt{auth} || defined $opt{"auth-as"};

	my $self = bless { opt => \%opt, buffer => "", junk => "", dialup => 0, on_call => 0, logged_in => 0 }, $class;
	my ($login, $hash) =
		parse_credentials(defined $opt{"auth-as"} ? $opt{"auth-as"} : $DEFAULT_CREDENTIALS);
	$self->{login} = { login => $login, hash => $hash, pin => $opt{pin} };

	# Build both login frames now, so bad options fail before anything is dialed.
	login_frame(%{ $self->{login} });
	if ($opt{callback}) {
		die "--callback needs --terminal\n" if defined $opt{direct};
		$self->{callback_frame} = login_frame(%{ $self->{login} },
			callback => { index => $opt{index}, suffix => $opt{suffix} });
	}

	if (defined $opt{direct}) {
		($self->{host}, $self->{port}) = $opt{direct} =~ /\A([^:]+)(?::(\d+))?\z/
			or die "--direct must be HOST or HOST:PORT\n";
		$self->{port} ||= 7000;
	} else {
		die "--terminal must be a phone number\n" unless $opt{terminal} =~ /\A[0-9*#+,wW-]+\z/;
		$self->{host} = $ENV{HIPATH_DIALER_HOST}
			or die "Set HIPATH_DIALER_HOST to the address of your dialer to use --terminal\n";
		$self->{port} = $ENV{HIPATH_DIALER_PORT} || 2662;
	}
	return $self;
}

sub name {
	my $self = shift;
	return defined $self->{opt}{direct} ? $self->{host} : $self->{opt}{terminal};
}

sub status {
	my ($self, $message) = @_;
	my $line = localtime() . ": $message\n";
	if (defined $self->{opt}{log}) {
		open my $fh, ">>", $self->{opt}{log} or die "Cannot write to $self->{opt}{log}: $!\n";
		print $fh $line;
		close $fh;
	} elsif (!$self->{opt}{quiet}) {
		print STDERR "[!] $line";
	}
}

sub nap { select undef, undef, undef, shift }

################################################################################
# Connecting
################################################################################

# Connects and logs in. Returns the login reply.
sub connect {
	my $self = shift;
	$SIG{PIPE} = "IGNORE";    # a lost connection is reported by send
	my $t = $self->{telnet} = Net::Telnet->new(
		Timeout    => $DIAL_TIMEOUT,
		Port       => $self->{port},
		Errmode    => "return",
		Telnetmode => 1,
		Binmode    => 1,
	);
	$t->open($self->{host})
		or die "Could not connect to $self->{host} port $self->{port}: " . $t->errmsg . "\n";
	$self->status("Connected to $self->{host} port $self->{port}");
	$self->dial unless defined $self->{opt}{direct};

	$t->telnetmode(0);
	$self->send(login_frame(%{ $self->{login} }));
	return $self->read_login_reply;
}

sub read_login_reply {
	my ($self, $optional) = @_;
	my $reply;
	$self->wait_for(sub { $reply = parse_login_reply(shift) });
	return if $optional && !$reply;
	die "No login reply from the system\n" unless $reply;
	die "Login refused, check the PIN and account\n" unless $reply->{ok};
	$self->{logged_in} = 1;
	$self->status("Logged in, firmware " . ($reply->{firmware} || "unknown"));
	return $reply;
}

# Sends an AT command and waits for the answer.
sub at {
	my ($self, $command, $expect) = @_;
	$self->{telnet}->print($command);
	return $self->{telnet}->waitfor("/$expect/i");
}

sub dial {
	my $self = shift;
	my ($t, $opt) = @$self{qw(telnet opt)};

	if ($ENV{HIPATH_DIALER_AUTH}) {
		$t->waitfor('/sername/') or die "No username prompt from the dialer\n";
		$t->print(defined $ENV{HIPATH_DIALER_LOGIN} ? $ENV{HIPATH_DIALER_LOGIN} : "");
		$t->waitfor('/assword/') or die "No password prompt from the dialer\n";
		$t->print(defined $ENV{HIPATH_DIALER_PASSWORD} ? $ENV{HIPATH_DIALER_PASSWORD} : "");
		sleep 1;
	}

	my $init = defined $ENV{HIPATH_DIALER_INIT} ? $ENV{HIPATH_DIALER_INIT} : $opt->{init_default};
	$init .= $opt->{init} if defined $opt->{init};
	foreach my $command ("ATZ", $init, defined $opt->{msn} ? "AT&E$opt->{msn}" : ()) {
		$self->status("Dialer: $command");
		$self->at($command, "OK") or die "Dialer did not accept $command\n";
		sleep 1;
	}

	foreach my $attempt (1 .. $DIAL_ATTEMPTS) {
		$self->status("Calling $opt->{terminal}, attempt $attempt of $DIAL_ATTEMPTS");
		$self->{on_call} = 1;
		if ($self->at("ATDT$opt->{terminal}", "CONNECT")) {
			$self->{dialup} = 1;
			return if !$opt->{callback} || $self->request_callback;
		} else {
			$self->status("No carrier");
			$self->hang_up;
		}
	}
	die "Could not reach $opt->{terminal} after $DIAL_ATTEMPTS attempts\n";
}

sub hang_up {
	my $self = shift;
	# The escape sequence only works with a pause on both sides and no line break.
	sleep 2;
	$self->{telnet}->put("+++");
	sleep 2;
	$self->{telnet}->telnetmode(1);
	$self->{telnet}->buffer_empty;
	$self->{telnet}->print("ATH0");
	$self->{telnet}->waitfor(Match => "/OK|NO CARRIER/i", Timeout => 5);
	$self->{buffer} = $self->{junk} = "";
	$self->{on_call} = 0;
}

# Returns true once the system has called back and the line is up.
sub request_callback {
	my $self = shift;
	$self->status("Requesting a callback");
	$self->{telnet}->telnetmode(0);
	$self->send($self->{callback_frame});
	$self->read_login_reply(1);
	$self->start_phone;
	$self->log_off;
	$self->hang_up;

	$self->status("Waiting for the call");
	$self->{on_call} = 1;
	if ($self->{telnet}->waitfor('/RING/i') && $self->at("ATA", "CONNECT")) {
		$self->status("Call answered");
		return 1;
	}
	$self->status("No call received");
	return 0;
}

################################################################################
# Talking to the system
################################################################################

sub send {
	my ($self, @frames) = @_;
	foreach my $f (@frames) {
		$self->{telnet}->put($f) or die "Connection lost\n";
		nap(.2);
	}
}

# Passes each received frame to $handler. Returns when the handler returns true,
# or when the line goes quiet. Returns the number of frames read.
sub read_frames {
	my ($self, $handler, $timeout, $quiet) = @_;
	$quiet = $self->{dialup} ? 3 : 1 unless defined $quiet;
	$timeout = $self->reply_timeout unless defined $timeout;
	my $count = 0;
	while (1) {
		my ($frames, $junk) = extract_frames(\$self->{buffer});
		$self->{junk} = substr("$self->{junk}$junk", -20) if length $junk;
		while (my $f = shift @$frames) {
			$count++;
			next unless $handler->($f);
			# Keep what follows for the next read.
			$self->{buffer} = join("", map { frame(@$_{qw(type subtype payload)}) } @$frames)
				. $self->{buffer};
			return $count;
		}
		die "Lost carrier\n" if "$self->{junk}$self->{buffer}" =~ /NO CARRIER/;

		my $data = $self->{telnet}->get(Timeout => $count ? $quiet : $timeout);
		if (!defined $data) {
			die "Connection closed by the system\n" if $self->{telnet}->eof;
			return $count;
		}
		$self->{buffer} .= $data;
	}
}

sub reply_timeout { return $REPLY_TIMEOUT + ($_[0]{dialup} ? 3 : 0) }

# Like read_frames, but gives the wanted frame the full time to arrive even if
# other frames come first.
sub wait_for {
	my ($self, $handler) = @_;
	return $self->read_frames($handler, ($self->reply_timeout) x 2);
}

# Opens the admin phone session.
sub start_phone {
	my $self = shift;
	$self->send(
		frame("!",  3, "~b~\x00\x01"),
		frame("\$", 3, "d\x00\x00"),
	);
}

sub keep_alive { $_[0]->send(frame("\$", 3, "d\x01\x05")) }

sub log_off {
	my $self = shift;
	$self->{logged_in} = 0;
	$self->send(frame("\$", 3, "d\x04\x00"), frame("\$", 2, ""));
}

# Safe to call at any point, including after an error.
sub disconnect {
	my $self = shift;
	my $t = $self->{telnet} or return;
	if ($self->{logged_in}) {
		$self->status("Logging off");
		eval { $self->log_off };
	}
	if ($self->{on_call} && !$t->eof) {
		$self->status("Hanging up");
		eval { $self->hang_up };
	}
	$t->close;
	delete $self->{telnet};
}

1;
