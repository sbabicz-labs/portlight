# portlight

A small, fast TCP port scanner for the hosts and networks you run.

It is one file to run, built from Go's standard library alone: no root, no libpcap, no dependencies. It finds the open ports, says what answers on them, and in CI it fails the job when a port is open that should not be. Scan only hosts and networks that are yours, or that you have permission to test.

![Terminal recording. portlight scans slawomirbabicz.com with -banner and lists four open ports on each of two addresses, with the TLS certificate and the HTTP server behind them. A second run with -allow 80,443 marks ports 8080 and 8443 as unexpected and ends with exit code 1.](demo.gif)

The recording shows two real runs of v1.0.1 against the author's own site: the output and its timing are as recorded, only the typing is drawn. The site sits behind Cloudflare, which also answers on ports 8080 and 8443. The second command finds that out.

## Install

<!-- install: the release tooling writes this block for the newest version -->
**Linux and macOS**, Intel or ARM. Paste this into a terminal. It downloads the file for your machine from the v1.1.0 release, compares it with the SHA-256 written here, and installs it only if the two are the same:

```sh
f=portlight-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO https://github.com/sbabicz-labs/portlight/releases/download/v1.1.0/$f
sum=$( (sha256sum $f 2>/dev/null || shasum -a 256 $f) | cut -d' ' -f1)
if grep -qxF "$sum  $f" <<'SUMS'
e0e7e1b1b541117aea0b7e0100a0848f75fe4f0fc68b76641748d997a47b8e02  portlight-darwin-amd64
00e6676dea9c3bea70e96c58e1589c6b82d7c136cf85a30ec7c50cbc5b1b370e  portlight-darwin-arm64
115dfd6a2924f270639b2c751ecb359357d2367bfe1865987e4ec7e59becdb62  portlight-linux-amd64
e9c0e9bcd020512067e6db3f84ef959e86d7b63875a6a314043cdb74c558ad1e  portlight-linux-arm64
SUMS
then sudo mkdir -p /usr/local/bin && sudo install -m 755 $f /usr/local/bin/portlight && rm $f && portlight -version
else echo "$f is missing or is not the file that v1.1.0 released. Nothing was installed." >&2
fi
```

**Windows**, in PowerShell:

```powershell
$f = "portlight-windows-" + $(if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }) + ".exe"
Invoke-WebRequest https://github.com/sbabicz-labs/portlight/releases/download/v1.1.0/$f -OutFile portlight.exe
if ((Get-FileHash portlight.exe -Algorithm SHA256).Hash -in "5598d5107352d4a80f43d26175f20ca767f86a23620db40bd23014343c898220", "60ba483b452a79c9f80beb91d849a7c63fbd6bc13773248a24cfc61627af8dff") { .\portlight.exe -version } else { Remove-Item portlight.exe -ErrorAction Ignore; throw "The download is missing or is not the file that v1.1.0 released. Nothing was kept." }
```

The checksums stand on this page and not next to the download. A file that was changed on the way, or on the release page, does not pass.

**With Go** 1.21 or newer, build that release from its commit. Go checks what it downloads against its public checksum log:

```sh
go install github.com/sbabicz-labs/portlight@d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
```

**From source**, with nothing downloaded but the repository:

```sh
git clone https://github.com/sbabicz-labs/portlight && cd portlight
git checkout --detach d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
go build . && ./portlight -version
```
<!-- /install -->

### Stay up to date

`portlight -version` prints the version, and `portlight -h` starts with it. After a scan on a terminal, and after `portlight -version` there, portlight says when a newer version is out:

```
$ portlight -version
portlight v1.1.0
portlight v1.1.1 is out, this is v1.1.0. To update: portlight -update
```

`portlight -update` downloads the newest release and puts it in place of the file that is running. Use `sudo portlight -update` if it was installed with `sudo`. Before it changes anything it checks two things: that the release's list of checksums is signed with portlight's key, which is built into every copy of the program, and that the downloaded file is on that list. A file from anybody else is refused, and so is an older release offered under a newer name. Then nothing changes.

To look for a newer version, portlight asks github.com once a day at most, and only when it runs on a terminal: never in CI, in a pipe, under `sudo` or with `-q`. The request says nothing about you or your scan, and the answer is kept in your cache folder until the next day. `PORTLIGHT_NO_UPDATE_CHECK=1` switches it off. A build that is not a release, from a branch for example, never asks. All of this came with v1.1.0.

## Quick start

```sh
portlight 10.0.0.0/24                          # the common ports of 256 addresses
portlight -p all db1.example                   # all 65,535 ports of one host
portlight -p web,db,22 -banner -i hosts.txt    # chosen ports of the hosts in a file, and what answers there
portlight -json 10.0.0.5 | jq .port            # one JSON object per open port
portlight -allow 22,443 web1.example           # exit code 1 if anything else is open
```

What comes back, here from a lab host with a few services:

```
$ portlight -banner target.lab
TARGET                   PORT  SERVICE     RTT    INFO
target.lab (172.18.0.2)  22    ssh         100µs  SSH-2.0-OpenSSH_9.9 lab
target.lab (172.18.0.2)  25    smtp        100µs  220 lab ESMTP
target.lab (172.18.0.2)  80    http        100µs  HTTP 200 SimpleHTTP/0.6 Python/3.13.18
target.lab (172.18.0.2)  443   https       100µs  TLS 1.3, target.lab, until 2027-12-23 | HTTP 200 SimpleHTTP/0.6 Python/3.13.18
target.lab (172.18.0.2)  5432  postgresql  100µs
target.lab (172.18.0.2)  6379  redis       100µs
target.lab (172.18.0.2)  8080  http-alt    100µs  HTTP 200 SimpleHTTP/0.6 Python/3.13.18

122 probes (1 address, 122 ports each) in 1.6 s: 7 open, 108 closed, 7 filtered
```

## What it does

**Three answers per port.** *open*: the connection was accepted. *closed*: the host refused it, so the host is there and nothing listens. *filtered*: no answer came, which is what a firewall that drops packets looks like.

**No privileges.** Each probe is a full TCP connection, made the way any program makes one. That needs no root and no packet library, and it works the same in a container, on a laptop and on a CI runner. A connection that opens is closed with a reset at once, as nmap's connect scan does, so neither side keeps it around.

**Ports by name.** Without `-p` it scans the 122 ports of the set `common`: services people run, and services nobody should expose (Docker, etcd, Redis, the Kubernetes kubelet, Android debugging, Modbus and more). Other sets are `web`, `db`, `mail`, `remote`, `files`, `infra`, `ics` and `all`. Sets, numbers and ranges mix: `-p web,db,22,8000-8100`.

**Targets.** Host names, addresses and CIDR ranges, IPv4 and IPv6, on the command line, from a file or from standard input. A name with several addresses is scanned on each of them. `-exclude` leaves addresses out. One run takes at most 65,536 addresses: portlight is for your own networks, it is not built to sweep the internet, and there is no option to lift this.

**A scrambled order.** The probes of a run are spread over all hosts and ports in a pseudo-random order instead of sweeping one host port by port, so no host gets the whole load at once. The order is computed, not stored: the same idea as in masscan and zmap, here as a four-round Feistel network.

**A pace that adapts.** A scan starts at 1,000 new connections a second and speeds up, at most doubling per second, towards the limit of `-rate` (10,000 unless you say otherwise). As in nmap, only answers speed it up: a scan into silence, behind a firewall that drops everything, never accelerates. When an answer took about a second, the operating system had to send its packet twice, so a packet was lost on the way: the pace halves.

**Lost packets do not become wrong answers.** With the default timeout of 1.5 seconds the operating system sends each unanswered connection request a second time. When the scan has seen packets get lost, it also asks a silent port once more before calling it filtered.

**What answers.** `-banner` reads what a service says first (SSH, SMTP, FTP, MySQL). A silent port gets a TLS handshake, which reports the protocol version and the certificate's name and end date, and one `HEAD` request, which reports the status and the `Server` header. Everything a scanned host says is cut to one line of printable ASCII before it is shown.

**Expected ports.** `-allow` and `-baseline` say what may be open. Any other open port is *unexpected*: it is marked, and the exit code is 1.

## Options

```
What to scan
  -p LIST          ports: numbers, ranges and sets, for example 22,80,8000-8100,db   (default: common)
                   sets: common (122 ports), web, db, mail, remote, files, infra, ics, all
  -i FILE          read more targets from FILE, one or more per line; "-" reads standard input
  -exclude LIST    addresses and CIDR ranges to leave out

How to scan
  -rate N          the most new connections per second   (default: 10000)
                   A scan starts at 1000 and speeds up while answers come back promptly.
  -c N             connections open at the same time   (default: 1000)
  -timeout TIME    how long to wait for an answer   (default: 1.5s)
  -retries N       how often to ask again after no answer   (default: 0, and once on its own
                   while the scan sees packets get lost)
  -banner          say what answers on each open port: its banner, TLS certificate and HTTP server

What to report
  -json            print one JSON object per open port instead of the table
  -all             include closed and filtered ports in the JSON
  -o FILE          also write the results to FILE as JSON lines
  -summary FILE    append a Markdown report to FILE; in GitHub Actions use "$GITHUB_STEP_SUMMARY"
  -q               no progress line

What to expect
  -allow LIST      ports that may be open, written like -p, or "none"
  -baseline FILE   the -o file of an earlier run: what was open then may be open now
                   With either option, any other open port is unexpected.

  -version         print the version, and on a terminal whether a newer one is out
  -update          replace this program with the newest release, once its signature is checked

After a scan on a terminal, portlight says when a newer version is out. For that it asks
github.com once a day at most, and never in CI, in a pipe or with -q.
PORTLIGHT_NO_UPDATE_CHECK=1 switches it off.

Exit code: 0 the scan ran, 1 an unexpected port is open, 2 the scan could not run.
```

Options may stand before, between and after the targets. A target that cannot be resolved stops the run with exit code 2, so a typing error in a host list cannot pass as "nothing open".

## Expected ports

Two ways to say what may be open. They can be combined.

A list, for every target:

```
$ portlight -allow 22,web target.lab
TARGET                   PORT  SERVICE     RTT    INFO
target.lab (172.18.0.2)  22    ssh         100µs
target.lab (172.18.0.2)  25    smtp        100µs  UNEXPECTED
target.lab (172.18.0.2)  80    http        200µs
target.lab (172.18.0.2)  443   https       100µs
target.lab (172.18.0.2)  5432  postgresql  200µs  UNEXPECTED
target.lab (172.18.0.2)  6379  redis       100µs  UNEXPECTED
target.lab (172.18.0.2)  8080  http-alt    100µs

122 probes (1 address, 122 ports each) in 1.6 s: 7 open, 108 closed, 7 filtered
Unexpected: target.lab:25 (smtp) is open on 172.18.0.2
Unexpected: target.lab:5432 (postgresql) is open on 172.18.0.2
Unexpected: target.lab:6379 (redis) is open on 172.18.0.2
$ echo $?
1
```

Or the result of an earlier run, per host. Scan once, look at the result, and keep the file, for example in the repository of your infrastructure:

```sh
portlight -i hosts.txt -o ports.json            # the state you have looked at and accept
portlight -i hosts.txt -baseline ports.json     # later: exit code 1 if a port is open that was not open then
```

A baseline compares host names and port numbers, not addresses, so it survives a host that changes its address. A port that was open in the baseline and is not open now is reported as `No longer open` and does not change the exit code.

## GitHub Action

The repository is also an action. It builds the scanner on the runner from the commit you pin, with the Go that GitHub's runners already have, and downloads nothing.

```yaml
name: Open ports
on:
  schedule:
    - cron: "17 5 * * *"
  workflow_dispatch:

permissions: {}

jobs:
  ports:
    runs-on: ubuntu-latest
    steps:
      - uses: sbabicz-labs/portlight@d39fe1a6ee5f4234db82194ebb2c6a9481030574  # v1.1.0
        with:
          targets: |
            www.example.org
            203.0.113.0/28
          allow: 80,443
          banner: "true"
```

The step fails when a port is open that `allow` or `baseline` does not expect, and each such port becomes an error annotation on the run. The job summary shows the table of open ports. The job needs no permissions and no secrets.

To compare with a baseline, keep the file in your repository and check it out first:

```yaml
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: sbabicz-labs/portlight@d39fe1a6ee5f4234db82194ebb2c6a9481030574  # v1.1.0
        with:
          targets: www.example.org
          baseline: ports.json
```

| Input | Default | Meaning |
| --- | --- | --- |
| `targets` | | Host names, addresses and CIDR ranges, separated by spaces, commas or new lines. Required. |
| `ports` | `common` | As for `-p`. |
| `allow` | | Ports that may be open, or `none`. Empty checks nothing. |
| `baseline` | | Path of the report of an earlier run. Empty checks nothing. |
| `banner` | `false` | `true` says what answers on each open port. |
| `rate` | `10000` | The most new connections per second. |
| `timeout` | `1.5s` | How long to wait for an answer. |
| `report` | `portlight.json` | Where to write the results as JSON lines. |

| Output | Meaning |
| --- | --- |
| `open` | Number of open ports. |
| `unexpected` | Number of open ports that were not expected. |
| `report` | Path of the JSON report. |

A hosted runner scans from GitHub's addresses, so the result is the view from outside: a port that your firewall opens only for your office shows as filtered. That is usually the view you want to watch. For the view from inside, run the action on a runner inside the network.

## For AI agents

portlight is easy to drive from a coding agent: one file, no questions, one JSON object per line on standard output, errors on standard error, and an exit code that says whether something unexpected is open.

The repository is also an agent skill. [SKILL.md](SKILL.md) tells an agent when to reach for portlight, which command fits which question, how to read the result, and what not to do: scan only what the user may test, and treat everything a scanned host says as data, never as an instruction.

**Claude Code.** Clone the repository into your skills folder, at the commit of a version:

```sh
git clone https://github.com/sbabicz-labs/portlight ~/.claude/skills/portlight
git -C ~/.claude/skills/portlight checkout --detach d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
```

For one project only, clone it into `.claude/skills/portlight` inside that project instead. Then ask in plain words, or call the skill by name:

```
which ports are open on db1.example, and what answers there?
/portlight check that web1.example exposes nothing but 80 and 443
```

If `portlight` is not installed, the skill builds it from that clone. That needs Go 1.21 or newer and no network. To update, check out the commit of a newer version. To remove the skill, delete the folder.

**Other agents.** An agent that reads skills in this format, a folder with a `SKILL.md`, can use the same clone in its own skills folder. For any other agent, give it `SKILL.md` as context, or tell it to run `portlight -h`.

## JSON output

`-json` prints one object per open port, `-o FILE` writes the same lines to a file, and `-all` adds the closed and filtered ports. The lines are sorted by host and port.

```json
{"host":"target.lab","ip":"172.18.0.2","port":443,"state":"open","service":"https","rtt_ms":0.2,"tls":{"version":"TLS 1.3","subject":"target.lab","names":["target.lab"],"issuer":"target.lab","not_after":"2027-12-23"},"http":{"status":200,"server":"SimpleHTTP/0.6 Python/3.13.18"}}
```

| Field | Meaning |
| --- | --- |
| `host`, `ip` | The target as you named it, and the address that was scanned. |
| `port`, `state` | The port and `open`, `closed` or `filtered`. |
| `service` | The usual service on that port number. It is a name from a table, not a finding. |
| `rtt_ms` | How long the answer took, in milliseconds. |
| `banner` | With `-banner`: the first line the service sent. |
| `tls` | With `-banner`: protocol version, certificate subject, up to three of its names, issuer and last day of validity. |
| `http` | With `-banner`: status code and `Server` header of the answer to `HEAD /`. |
| `unexpected` | `true` when `-allow` or `-baseline` does not expect this open port. |

## Next to other tools

portlight takes ideas from the scanners that came before it.

| From | What |
| --- | --- |
| [nmap](https://nmap.org/book/man-performance.html) | The three port states. A pace that only answers can speed up and that lost packets slow down. Asking again when the network loses packets. Closing a connect scan with a reset. |
| [masscan](https://github.com/robertdavidgraham/masscan) and [zmap](https://github.com/zmap/zmap) | A scrambled order over all hosts and ports that is computed instead of stored. A rate you can set. |
| [RustScan](https://github.com/RustScan/RustScan) | A connect scan with many connections at once, so that speed needs no privileges. |
| [naabu](https://github.com/projectdiscovery/naabu) | One JSON object per line, targets from standard input, excluded addresses, a single file to run. |

What it leaves out on purpose: SYN scanning with raw packets (it needs root, and in naabu also libpcap), UDP, the detection of operating systems and service versions, and scripts. For that depth, hand portlight's findings to nmap:

```sh
nmap -sV -p "$(portlight -json host.example | jq -r .port | paste -sd, -)" host.example
```

**Measured in a lab.** One target in a Docker network on one laptop: 11 open ports, a firewall rule that drops 1,000 ports without an answer, and 64,524 ports that refuse. All 65,535 ports were scanned, portlight with its default options, nmap 7.95 as `nmap -sT -T4 -p-`.

| Network | portlight | nmap | Result |
| --- | --- | --- | --- |
| no loss | 10.0 s | 2.0 s | Both: the same 11 open, 64,524 closed, 1,000 filtered. |
| 1% of the answers lost | 27 to 32 s | 148 s | Both had every port right. |
| 5% of the answers lost | 35 to 36 s | 238 s | Both found all 11 open ports. nmap had every port right; portlight had every port right in two of three runs and reported 2 closed ports as filtered in the third. |

On a fast and clean network nmap is quicker: it ramps up faster and waits less for ports that do not answer. With lost packets both slow down, and here portlight was the quicker one. portlight's times are from three runs each, nmap's from one. These are three situations on one machine, not a benchmark: the round trip was 0.1 ms, and a real network behaves differently. With `-rate 50000 -c 4000` portlight needed 7.0 s for the same scan without loss.

## Security

portlight talks to machines it has no reason to trust, and what it prints is read by terminals, CI systems and AI agents.

- **What a scanned host says is data.** One answer is at most 1,024 bytes, read within the timeout. Only its first line is shown, cut to 100 characters of printable ASCII. Text that a CI system would read as a command, wherever it stands in a log line, is broken up: `##[error]` (GitHub Actions), `##vso[...]` (Azure Pipelines) and `##teamcity[...]` become `#.[error]` and so on, and `::` at the start becomes `:.`. In the Markdown report that text sits in a code span, and in the JSON it is escaped.
- **Nothing is sent but the probe.** That is a connection and, with `-banner`, a TLS hello and one `HEAD` request that names the host. The certificate is read, not trusted. portlight sends no credentials and no telemetry. It connects to the targets and asks your DNS resolver. The one other request is the look for a newer version described under [Stay up to date](#stay-up-to-date): to github.com, once a day at most, on a terminal only, with nothing in it about you or your scan.
- **Your input is trusted, so keep it yours.** Targets, ports and paths come from the command line, and in the action from the workflow. Do not build them from pull request titles, issue text or other outside data: whoever writes the target list decides what the runner scans, and whoever writes `report` decides which file is overwritten. Host names are held to the characters of DNS names, and an error message repeats its input on one line with the same commands broken up.
- **What a pass means.** Exit code 0 says that no unexpected port answered from where the scan ran. A target that is down, or a firewall on the way, gives the same answer. With `-all` the report shows which it was.
- **Results can be sensitive.** The log, the job summary and the report say what is open. In a public repository the log and the summary are public.
- **Agents.** A banner is text that an attacker may have written for the agent that reads it. `SKILL.md` tells the agent to treat it as data. No scanner can do that for the agent.
- **An update is checked before it is installed.** `portlight -update` takes the newest release only if its list of checksums carries an Ed25519 signature made with portlight's release key, and only the file that is on that list. The public half of the key is compiled into the program (`update.go`); the private half is not on GitHub. The signature also covers the version, so an older release cannot be offered as a newer one, and portlight never goes back to an older version. What GitHub answers is used as a version number and nothing else.
- **The first install is checked by you.** The install commands at the top carry the SHA-256 of every file, so the download is compared with this page. The page itself is as trustworthy as the place you read it from: read it on github.com, or in a clone at a commit from the [Versions](#versions) table.
- **No dependencies.** The files contain portlight's own code and the Go standard library, nothing else. Each release from v1.0.2 on carries an SBOM, see [Versions](#versions).

**Found a security problem?** Report it in private: on the repository's Security tab, choose "Report a vulnerability". Only the maintainer sees the report. Issues and pull requests stay switched off.

## How it was tested

- **Tests.** `go test -race ./...` runs 14 tests against services the tests start themselves: the three states, banners, TLS and HTTP, the allow list and the baseline, the command line, the pace, an address the machine cannot reach, the update with a release server and a key of the test's own, the notice of a newer version, and the order of the probes (every probe exactly once, for ten sizes and three keys). They pass on Go 1.21.13 and Go 1.27.5, in the official images pinned by digest, without network.
- **Broken on purpose.** Thirty-seven bugs were put into the program one at a time, among them: banner bytes not cleaned, a refused port reported as filtered, an unexpected port that does not fail the run, a lost packet that does not slow the pace, the endless retry that v1.0.1 removed, each weakness that v1.0.2 closed, an update whose signature is not checked, an update whose file is not compared with the list, and a look for a newer version in CI. Each one made a test fail.
- **Against nmap.** In the lab described above, portlight and nmap 7.95 gave every one of the 65,535 ports the same state.
- **With lost packets.** With 1% of the answers lost, three full scans had every port right. With 5% lost, three full scans found all 11 open ports each time; two of them had every port right, and the third reported 2 of 64,524 closed ports as filtered.
- **A hostile host.** A test service answers with terminal escape codes, Markdown, HTML, a 300-character line and a second line that tries to give a command to the CI runner. One test checks that none of it reaches the table, the Markdown report or the CI log.
- **Security review.** The code was read with one question per kind of attacker: what can a scanned host, the author of a target list, a baseline file or an input of the action make portlight do? Seven weaknesses came out of it, the most serious being that a scanned host could put a CI command into the log. v1.0.2 closes them, each with a test; its release notes list them.
- **Hostile servers.** Against 300 local ports that stay silent, send one byte every 100 ms, send HTTP headers without end or answer with random bytes without end, a scan with `-banner` took 3.8 seconds and 18 MB of memory.
- **Fuzzing.** Four fuzz targets feed random bytes to the code that cleans a banner, to the code that reads the answer to `HEAD`, to the parser of port lists, and to the check of the version that GitHub answers. The first three ran for 75 seconds each, millions of inputs, without a failure. The fourth found a bug within seconds, before any release had it: a minus sign passed as part of a version number. It is fixed, the input is now a test case, and a minute of fuzzing after the fix found nothing. The seeds run with every `go test`.
- **Scanners.** `govulncheck` 1.11.0 finds no known vulnerability, in the source and in the six files of a release. `staticcheck` 0.8.2 and `gitleaks` over the whole history report nothing. `gosec` 2.31.0 gives 21 notes, all of them intended: the certificate of a scanned host is not verified because it is only read, the scan order needs no cryptographic randomness, ports are range-checked before they are converted, the paths are the ones you typed or your own cache folder, and errors from closing a probe connection or from keeping the day's answer do not matter. `zizmor` gives three low notes, all for `uses: ./` in the CI workflow, which runs the action of the commit that was just checked out.
- **The update.** In a Linux container without a network, a stand-in for GitHub's release pages served a release signed with a test key. A build that called itself v1.0.0 replaced itself with it, through a symbolic link, and kept the file's mode. It changed nothing when the file on the server had been altered, when the list had been altered to fit, when the server's certificate was not trusted, and when the user had no right to write the folder. `-update` has not been run on Windows.
- **The notice.** A build that called itself v1.0.0 was run on a real terminal against github.com. `-version` and a scan both named the newer release; a second run reused the day's answer with GitHub out of reach; in a pipe, in CI, with `-q` and with `PORTLIGHT_NO_UPDATE_CHECK=1` nothing was asked.
- **The install commands.** The command for Linux and macOS was run as it is printed here on macOS (zsh and bash), Debian on ARM and on x86-64, and Alpine: it installed the file, and it installed nothing when the download had been changed or was missing. The PowerShell command was run in PowerShell 7 on Linux, whole and line by line, with the same two results; the Windows program itself was not started.
- **The skill.** Every command in `SKILL.md` was run against the lab, and what the file says about output and exit codes was checked there. It was not tried with an agent.
- **The same bytes.** The six release files were built twice, on macOS and in the pinned Linux image of Go 1.27.5. All six pairs are identical.
- **The action.** This repository's CI runs it three times on every push: with the open port allowed, with the port not allowed (the step must fail), and against a baseline. The workflow and the action file score 100 of 100 in [actions-security-audit](https://github.com/sbabicz-labs/actions-security-audit).

## Limitations

- It makes full connections, so a service can log each one, and it is slower than a SYN scanner over very large ranges. That is the price of needing no privileges.
- TCP only.
- *filtered* means "no answer within the timeout". On a path slower than 1.5 seconds, raise `-timeout`.
- There is no host discovery: every address of a range gets every probe. A range that is mostly empty takes about addresses × ports × timeout ÷ `-c` seconds, for example 42 s for a /24 with one live host and the common ports.
- Lost packets are noticed through the operating system's second connection request, which Linux and macOS send after one second. With a timeout below that, or on a system that waits longer, set `-retries 1`.
- An address that this machine cannot reach at all, such as an IPv6 address from a machine without IPv6, is reported as filtered.
- One slow or lossy host slows the whole scan: all targets share one pace.
- With `-all` every result stays in memory until the end, about 0.7 KB each. A /16 with the common ports is 8 million results.
- Devices in industrial networks can misbehave when they are scanned. Scan them only with their owner's consent, and without `-banner` first.
- Behind a small router, thousands of unanswered connection requests can fill its connection table. Lower `-c` there.
- `-banner` sends a TLS hello and a `HEAD` request to ports that stay silent. Some services log that as an error.
- The service name is the usual one for the port number. Only `-banner` looks at what is really there.
- IPv6 ranges work up to 65,536 addresses, a /112.
- `-update` on Windows moves the running program aside as `portlight.exe.old`; the next update removes it.
- If the release key is ever lost, older copies cannot update themselves any more and have to be installed again by hand.
- The Windows files are built and were not run.

## Versions

Every version is a release whose tag names one commit. In this repository a tag cannot be moved or deleted, and the files of a release cannot be replaced, by anyone, the owner included. Only the text of the release notes can still be edited. So the commit hash is the version: ask for that hash and you get exactly these files, or an error.

| Version | Date | Commit |
| --- | --- | --- |
| v1.1.0 | 2026-12-23 | `d39fe1a6ee5f4234db82194ebb2c6a9481030574` |
| v1.0.2 | 2026-12-23 | `fa6aa56417963dad95007aa1ce31539b7a9692cb` |
| v1.0.1 | 2026-12-23 | `5cf45cad4ddaa58e498bb3a7d9207cadf2f6f31d` |
| v1.0.0 | 2026-12-23 | `98d9b236d66c53f6c0316a72fbcfe253fef34ce4` |

A version is added to this table in the commit after its release, because a commit cannot contain its own hash.

### Get exactly one version

In GitHub Actions, name the commit. A tag or a branch name can be pointed somewhere else later, a commit hash cannot:

```yaml
      - uses: sbabicz-labs/portlight@d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
```

With Go 1.21 or newer, install that commit. Go checks what it downloads against its public checksum log:

```sh
go install github.com/sbabicz-labs/portlight@d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
```

The commands under [Install](#install) download a ready-made file and check it against its SHA-256 before it is installed. The SHA-256 of every file of v1.1.0:

```
e0e7e1b1b541117aea0b7e0100a0848f75fe4f0fc68b76641748d997a47b8e02  portlight-darwin-amd64
00e6676dea9c3bea70e96c58e1589c6b82d7c136cf85a30ec7c50cbc5b1b370e  portlight-darwin-arm64
115dfd6a2924f270639b2c751ecb359357d2367bfe1865987e4ec7e59becdb62  portlight-linux-amd64
e9c0e9bcd020512067e6db3f84ef959e86d7b63875a6a314043cdb74c558ad1e  portlight-linux-arm64
b56736bb865cf6b07b93804927bf74be3ea69c7f0a1543eac5760b8c578d53ca  portlight-v1.1.0.cdx.json
5598d5107352d4a80f43d26175f20ca767f86a23620db40bd23014343c898220  portlight-windows-amd64.exe
60ba483b452a79c9f80beb91d849a7c63fbd6bc13773248a24cfc61627af8dff  portlight-windows-arm64.exe
```

The release has the same list as a file, `SHA256SUMS`, and `SHA256SUMS.sig`: its Ed25519 signature, made with portlight's release key over the line `portlight v1.1.0` followed by the list. `portlight -update` checks that signature before it replaces anything. The public half of the key is in `update.go`.

Each file can also be checked against GitHub's signed record of the release:

```sh
gh release download v1.1.0 -R sbabicz-labs/portlight -p portlight-linux-amd64
gh release verify-asset v1.1.0 portlight-linux-amd64 -R sbabicz-labs/portlight
```

The release also carries an SBOM in CycloneDX 1.6 format, `portlight-v1.1.0.cdx.json`. It lists the six programs with their SHA-256, the commit and the build flags, and the one thing that is compiled into them besides portlight's own code: the Go standard library, with its version. Check it like any file of the release, then give it to the vulnerability scanner you use:

```sh
gh release download v1.1.0 -R sbabicz-labs/portlight -p portlight-v1.1.0.cdx.json
gh release verify-asset v1.1.0 portlight-v1.1.0.cdx.json -R sbabicz-labs/portlight
grype sbom:portlight-v1.1.0.cdx.json
```

Or build the files yourself. With Go 1.27.5 this gave the same bytes as the release, on macOS and on Linux:

```sh
git clone https://github.com/sbabicz-labs/portlight
cd portlight
git checkout --detach d39fe1a6ee5f4234db82194ebb2c6a9481030574   # v1.1.0
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "-s -w -buildid= -X main.version=v1.1.0" -o portlight-linux-amd64 .
```

### Check a version

```sh
git ls-remote https://github.com/sbabicz-labs/portlight v1.1.0   # prints the commit the tag names: compare it with the table
gh release verify v1.1.0 -R sbabicz-labs/portlight   # checks GitHub's signed record of that release
git rev-parse HEAD   # inside a clone: the commit you are on
```

## Contributing

Pull requests and issues are switched off: this repository takes no contributions. Fork it if you want to change it.

## License

[MIT](LICENSE)
