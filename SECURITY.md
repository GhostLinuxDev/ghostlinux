# Security

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers see the report.

Please do not open a public issue, pull request or discussion for a security problem.

A useful report will tell us:

- what is affected: GoHost, `ghost`, the image or kernel build, the release files or their signatures
- the release, tag or commit you found it in
- how to reproduce it, ideally on a local node from `make start-image`
- what an attacker could do with it, and from where: the internet, the private network, an app on the node, or someone holding an operator's key

## What happens next

We aim to answer within a week, and to keep you told as we work out a fix. When a fix is released we publish a GitHub security advisory that names the affected releases and credits you, unless you would rather not be named.

A complicated fix can take longer. We will say so if it does.

## Supported releases

Until version 1.0, only the latest release and `main` get security fixes. Nodes should follow the `stable` or `testing` channel so they take a fix in their next update window. A fix can also be pushed sooner with `ghost upgrade`.

## Keys

Once releases are signed, the project root key's fingerprint will be published in the README and on the project's own site. If you think a project or maintainer key has been lost or misused, or you find a release whose signature or hashes do not match, report it as above and say so in the title. Do not install the release.

## Not ours to fix

Report these upstream, and tell us too if ghostlinux needs a new release because of them:

- The Linux kernel: see https://docs.kernel.org/process/security-bugs.html
- Go and its standard library: see https://go.dev/doc/security/policy
- GRUB and the Debian packages the build uses: see https://www.debian.org/security/
- DigitalOcean or another provider's platform: report to that provider

Problems in an app you deploy with `ghost deploy` belong to that app, unless GoHost let it do something it should not, such as reach another app, open a port it was not given, or change the node.
