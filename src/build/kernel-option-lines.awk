# Says which kernel option caused each compiled source file to be built, by
# reading the kernel's own Makefiles. build-kernel.sh runs it after a build.
#
#   awk -f kernel-option-lines.awk -v root=<source tree> -v config=<.config> < list
#
# The list on standard input names one compiled source file a line, relative
# to the tree, such as ./drivers/scsi/sd.c. Each output line holds the option,
# the file's line count and its path, separated by tabs.
#
# A file belongs to the nearest option that guards it: the one on its own
# line in its folder's Makefile, such as obj-$(CONFIG_BLK_DEV_SD) += sd.o, or
# else the one that guards its folder in the Makefile above, and so on up. A
# file with no option on the way up is "always built". This is an estimate: a
# file two options ask for goes to the first one found, and headers are not
# counted.
#
# With -v strict=1 a file that no Makefile names is left out, which turns a
# list of every source file into a guess at the ones a build compiles. That is
# for testing this script without a build.

BEGIN {
	while ((getline line < config) > 0) {
		if (line ~ /^CONFIG_[A-Za-z0-9_]+=[ym]$/) {
			sub(/=.*/, "", line)
			enabled[line] = 1
		}
	}
	close(config)
}

{
	path = $0
	sub(/^\.\//, "", path)
	dir = dirname(path)
	name = path
	sub(/^.*\//, "", name)
	sub(/\.[cS]$/, ".o", name)
	missing = 0
	option = owner(dir, name, 0)
	if (strict && missing) {
		next
	}
	count = 0
	file = root "/" path
	while ((getline line < file) > 0) {
		count++
	}
	close(file)
	printf "%s\t%d\t%s\n", option, count, path
}

function dirname(p) {
	if (p !~ /\//) {
		return "."
	}
	sub(/\/[^\/]*$/, "", p)
	return p
}

function basename(p) {
	sub(/^.*\//, "", p)
	return p
}

# owner returns the option that guards the object or folder named token in
# dir's Makefile, looking further up when that Makefile names no option.
function owner(dir, token, depth,    entry, parts, base, option) {
	load(dir)
	if (!((dir, token) in entries) && dir != ".") {
		# A Makefile may name a file in a folder below it, as sub/file.o.
		load(dirname(dir))
	}
	if (!((dir, token) in entries)) {
		if (token ~ /\.o$/) {
			missing = 1
		}
		return above(dir)
	}
	entry = entries[dir, token]
	split(entry, parts, "\t")
	base = parts[1]
	option = parts[2]
	if (option != "") {
		return option
	}
	if (base ~ /^(obj|lib|core|libs|drivers|head|extra|always)$/ || depth > 8) {
		return above(dir)
	}
	# The object is one part of a larger one, as in ext4-y += inode.o. The
	# larger one has its own line.
	return owner(dir, base ".o", depth + 1)
}

function above(dir,    parent) {
	if (dir == ".") {
		return "(always built)"
	}
	parent = dirname(dir)
	load(parent)
	if (!((parent, basename(dir) "/") in entries)) {
		if (hasmakefile[parent] && hasmakefile[dir]) {
			missing = 1
		}
		if (parent == ".") {
			return "(always built)"
		}
		return above(parent)
	}
	return owner(parent, basename(dir) "/", 0)
}

# load reads dir's Kbuild file or Makefile once and records, for each object
# and folder it names, the variable it was added to and the option on it.
function load(dir,    file, line, more, depth, stack, i, active, condition, lhs, rhs, option, base, n, words, word, sub_dir, where) {
	if (dir in loaded) {
		return
	}
	loaded[dir] = 1
	file = root "/" dir "/Kbuild"
	if ((getline line < file) < 0) {
		file = root "/" dir "/Makefile"
		if ((getline line < file) < 0) {
			return
		}
	}
	close(file)
	hasmakefile[dir] = 1
	depth = 0
	while ((getline line < file) > 0) {
		while (line ~ /\\$/) {
			sub(/\\$/, " ", line)
			if ((getline more < file) <= 0) {
				break
			}
			line = line more
		}
		sub(/#.*/, "", line)
		if (line ~ /^[ \t]*(ifdef|ifndef|ifeq|ifneq)[ \t(]/) {
			depth++
			stack[depth] = guard(line)
			continue
		}
		if (line ~ /^[ \t]*else/) {
			sub(/^[ \t]*else[ \t]*/, "", line)
			if (line ~ /^(ifdef|ifndef|ifeq|ifneq)/) {
				stack[depth] = guard(line)
			} else {
				stack[depth] = ""
			}
			continue
		}
		if (line ~ /^[ \t]*endif/) {
			if (depth > 0) {
				depth--
			}
			continue
		}
		if (!match(line, /^[ \t]*[A-Za-z0-9_.$(),:\/-]+[ \t]*(\+=|:=|=)/)) {
			continue
		}
		lhs = substr(line, 1, RLENGTH)
		rhs = substr(line, RLENGTH + 1)
		sub(/[ \t]*(\+=|:=|=)$/, "", lhs)
		sub(/^[ \t]*/, "", lhs)
		if (lhs !~ /-(y|objs|\$\(.*\))$/) {
			continue
		}
		# Leave out lines inside a test for an option this build has off.
		active = 1
		condition = ""
		for (i = 1; i <= depth; i++) {
			if (stack[i] == "!") {
				continue
			}
			if (stack[i] != "") {
				if (!(stack[i] in enabled)) {
					active = 0
				}
				condition = stack[i]
			}
		}
		if (!active) {
			continue
		}
		option = ""
		if (match(lhs, /CONFIG_[A-Za-z0-9_]+/)) {
			option = substr(lhs, RSTART, RLENGTH)
			if (!(option in enabled)) {
				continue
			}
		} else if (lhs ~ /\$\(/) {
			continue
		} else {
			option = condition
		}
		base = lhs
		sub(/-(y|objs|\$\(.*\))$/, "", base)
		n = split(rhs, words, /[ \t]+/)
		for (i = 1; i <= n; i++) {
			word = words[i]
			if (word !~ /^[A-Za-z0-9_.\/+-]+(\.o|\/)$/) {
				continue
			}
			where = dir
			if (word ~ /\/$/) {
				# arch/x86/pci/ in arch/x86/Makefile means the folder pci.
				sub(/\/$/, "", word)
				word = basename(word) "/"
			} else if (word ~ /\//) {
				sub_dir = dirname(word)
				where = (dir == "." ? sub_dir : dir "/" sub_dir)
				word = basename(word)
			}
			if (!((where, word) in entries)) {
				entries[where, word] = base "\t" option
			}
		}
	}
	close(file)
}

# guard returns the option a conditional line tests for, "" when it tests
# something else, and "!" when it tests that an option is off.
function guard(line,    option) {
	if (!match(line, /CONFIG_[A-Za-z0-9_]+/)) {
		return ""
	}
	option = substr(line, RSTART, RLENGTH)
	if (line ~ /^[ \t]*ifdef/) {
		return option
	}
	if (line ~ /^[ \t]*ifeq/ && line ~ /[(,][ \t]*y[ \t]*[,)]/) {
		return option
	}
	if (line ~ /^[ \t]*ifneq/ && line ~ /,[ \t]*\)/) {
		return option
	}
	return "!"
}
