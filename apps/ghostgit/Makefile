# ghost build and ghost deploy run make ghost-build, which writes ghostgit
# as a static Linux executable to bin/app.
.PHONY: ghost-build repo
ghost-build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o bin/app .

# make repo <name> creates a repository, such as project or team/project, on
# the ghostgit server GHOST_GIT_SERVER, such as https://git.example.com,
# which secrets/local.env sets, or else the environment. It signs in as
# $USER with a token that has the admin right, which curl asks for. A
# repository is private unless PUBLIC=true, starts on the branch BRANCH,
# and takes force pushes unless DENY_FORCE_PUSH=true.
-include secrets/local.env
BRANCH ?= main
PUBLIC ?= false
DENY_FORCE_PUSH ?= false

# The words after repo are its name, not targets of their own.
ifeq (repo,$(firstword $(MAKECMDGOALS)))
NAME := $(wordlist 2,$(words $(MAKECMDGOALS)),$(MAKECMDGOALS))
ifneq ($(NAME),)
$(eval $(NAME):;@:)
endif
endif

repo:
	@test -n "$(GHOST_GIT_SERVER)" || { echo "Set GHOST_GIT_SERVER in secrets/local.env to the ghostgit server, such as GHOST_GIT_SERVER=https://git.example.com" >&2; exit 2; }
	@test -n "$(NAME)" || { echo "Name the repository: make repo project, or make repo team/project" >&2; exit 2; }
	@test "$(words $(NAME))" = 1 || { echo "Name one repository: make repo project" >&2; exit 2; }
	@case "$(PUBLIC)$(DENY_FORCE_PUSH)" in truetrue|truefalse|falsetrue|falsefalse) ;; *) echo "PUBLIC and DENY_FORCE_PUSH are true or false" >&2; exit 2;; esac
	@curl --fail-with-body -sS -u "$$USER" -X POST "$(GHOST_GIT_SERVER)/admin/repos" -H 'Content-Type: application/json' \
		-d '{"name":"$(NAME)","branch":"$(BRANCH)","public":$(PUBLIC),"deny_force_push":$(DENY_FORCE_PUSH)}'
	@echo "Created $(NAME). Clone it with: git clone $(GHOST_GIT_SERVER)/$(NAME).git"
