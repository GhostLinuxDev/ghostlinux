# awk -f kernel-option-lines.awk -v root=<source tree> -v config=<.config> < list
#
# Read one relative source path per line. Emit the nearest controlling kernel
# option, line count and path as tab-separated fields. Search parent Makefiles
# for unguarded objects and mark unconditional files "always built".
#
# Estimates exclude headers and use the first matching option. For tests
# without a build, -v strict=1 skips files absent from Makefiles.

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

# Search parent Makefiles for the nearest controlling option.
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
	# Follow composite objects such as ext4-y to their own rule.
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

# Cache Kbuild or Makefile assignments and guards per directory.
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

# Return the tested option, "!" for a disabled test or "" for other conditions.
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
