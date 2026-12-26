# Read build-kernel.sh followed by kernel.config. Keep commands and Kconfig
# directives verbatim, including quoted values containing '#'.
FILENAME == ARGV[1] {
	if (/^[[:space:]]*# BEGIN kernel config[[:space:]]*$/) {
		starts++
		inside = 1
	} else if (/^[[:space:]]*# END kernel config[[:space:]]*$/) {
		ends++
		inside = 0
	} else if (inside && NF && !/^[[:space:]]*#/) {
		print
		commands++
	}
	next
}

# Kconfig treats explicit exclusions as settings.
NF && (!/^[[:space:]]*#/ || /^[[:space:]]*# CONFIG_[[:alnum:]_]+ is not set[[:space:]]*$/)

END {
	if (starts != 1 || ends != 1 || inside || !commands) {
		print "Missing or invalid kernel config block" > "/dev/stderr"
		exit 1
	}
}
