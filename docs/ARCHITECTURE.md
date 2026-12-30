# tapwatch architecture

tapwatch is a network security monitor for a home or small office. It watches a mirrored copy
of the router's uplink with Zeek, runs plain-code detectors over the logs, optionally asks a small
AI model to triage what the code found, and routes every case to **alert**, **digest** or **log**.

This document covers how it's built and why. For what it catches and how to install it, start
with the [README](../README.md). Rule-by-rule specs are in [detections/DESIGN.md](detections/DESIGN.md).

**Contents:**
[Goals](#design-goals-and-non-goals) ·
[Data flow](#data-flow) ·
[Components](#components) ·
[Case lifecycle and routing](#case-lifecycle-and-routing) ·
[Host context](#host-context-and-agent-awareness) ·
[State](#state-and-persistence) ·
[Security and privacy](#security-and-privacy-model) ·
[Deployment](#deployment) ·
[Testing and eval](#testing-and-evaluation) ·
[Design decisions](#key-design-decisions) ·
[Extending](#extension-points)

## Design goals and non-goals

**Goals**

- **Network first, an agent only where one fits.** Phones, TVs, cameras and IoT can't run an agent,
  so the main sensor is the network: a switch mirror port and Zeek, with nothing installed on those
  devices. Computers that can run [osquery](https://osquery.io) (Windows, macOS, Linux) can
  optionally get the endpoint agent: osquery, plus Sysmon on Windows (see
  [what runs on the endpoints](#what-runs-on-the-endpoints)).
- **Quiet by default.** A household has no SOC. Most cases are logged, a few reach a daily digest,
  and only things worth a phone push alert.
- **Code produces facts; the AI only judges.** Counting, timing, baselines, addresses and "is this
  domain normal?" stay in deterministic code. The AI reads a short summary in words.
- **The AI can't silence what code has proven.** Always-alert rules skip the AI, and code-proven
  floors and ceilings bound whatever it says.
- **Local-first.** Logs, cases and learned state stay on the box. The AI is optional, and what it
  sees is minimised and scrubbed.
- **One small box, few dependencies.** Standard-library Python plus PyYAML, SQLite, and Zeek in a
  container. It runs on a mini PC, or on a Windows PC through WSL.

**Non-goals**

- Not a SIEM or EDR: there's no event store beyond Zeek logs and SQLite. The endpoint agent takes
  osquery snapshots plus the connection events Sysmon (Windows) and eBPF (Linux) feed it; there's no
  general process-event store.
- No inline blocking. tapwatch is passive and never sits in the traffic path.
- No cloud hosting, multi-site or mobile app (see the [roadmap](ROADMAP.md)). The one server besides the box is
  optional and the owner's own: a Fleet server (`deploy/fleet`) the agents on other computers can report to.
- Host context ("which program made this traffic") reads the agent only on the machine tapwatch runs on. Agents
  on other computers either log locally, where tapwatch can't read them, or report through Fleet, where they get
  the endpoint rules but not yet host context for network cases ([#14](https://github.com/barnabys-drew/tapwatch/issues/14)).

## Data flow

```mermaid
flowchart LR
    subgraph NET["Your network"]
        RTR["Router / firewall"] ---|uplink| SW["Managed switch"]
        SW --- DEV["Phones, PCs, cameras, IoT"]
    end

    SW ==>|"mirror (SPAN) port"| ZEEK
    RTR -.->|"syslog / CEF (optional)"| SYS

    subgraph BOX["tapwatch box"]
        ZEEK["Zeek capture"] --> LOGS[("JSON logs<br/>conn · dns · ssl · http · dhcp · ftp<br/>hourly rotation")]
        SYS["tapwatch syslog"] -->|udm.log| LOGS
        SUR["Suricata (optional)"] -.->|eve.json| LOGS
        AGT["Endpoint agents (optional)<br/>osquery results"] -->|osqueryd.*.log| LOGS
        FLEET["Fleet server (optional)<br/>other computers' agents"] -->|"fleet.results_log"| LOGS
        LOGS --> FOL["Follower<br/>tail -F, survives rotation"]
        FEEDS[("Offline lists<br/>Tranco · IEEE OUI · iptoasn · UT1 kinds<br/>KEV · OSV · NVD")] --> DET
        DET -.->|"unlisted domain, once per 30 days"| CAT["Categorizer (optional)<br/>small model, rate-limited"]
        FOL --> HP{"LAN device and the house's<br/>own public address?"}
        HP -->|yes| SKIP["skipped"]
        HP -->|no| DET["Detectors (code)<br/>baselines · first-seen · prevalence"]
        DET --> DEDUPE{"seen within<br/>dedupe window?"}
        DEDUPE -->|yes| HIT["count a hit"]
        DEDUPE -->|no| HC["Host context (optional)<br/>osquery + agent transcripts"]
        HC --> SUM["Summarizer<br/>words, no internal IPs"]
        SUM --> ROUTER["Router<br/>alert · digest · log"]
        ROUTER --> DB[("SQLite<br/>cases · notes · audit<br/>suppressions · state")]
        DB --> UI["Case desk<br/>web UI"]
        DB --> DIG["Daily digest"]
        DB --> JDG["Learned judge<br/>shadow; auto-close off"]
        LOGS -.->|nightly| HIST["Daily summaries<br/>per device, 90 days"]
        HIST --> LH["Long-horizon rules<br/>R30–R34"]
        LH --> DEDUPE
        WD["Watchdog"]
    end

    SUM -->|"3–4 line summary"| JEV["Jev (optional)"]
    JEV -->|"typed verdict"| ROUTER
    ROUTER -->|alert| OUT["ntfy · Discord · Teams<br/>email · webhook · Herdr"]
    DIG --> OUT
    WD -->|"capture or alerter down"| OUT
```

One record at a time: the follower yields a Zeek record, every detector sees it, and each `Case`
a detector returns goes through `Pipeline.handle()` ([pipeline.py](../src/tapwatch/pipeline.py)). Before the
detectors, `Pipeline.process` drops a record between a LAN device and the house's own public address
(`network.public_ips`, `detectors.hairpin`): devices reaching each other through it never left the house, and
the eval harness skips the same records. An agent's software snapshot also goes to the inventory tables here.

1. **Dedupe.** If the same case key (detector + device + main indicator) was recorded within
   `dedupe_seconds` (default 1 h), bump its hit count and stop. Nothing is re-asked or re-sent.
2. **Host context.** For a case on the tapwatch machine, attach `host_*` facts from osquery and
   Claude Code transcripts. "The tapwatch machine" means whatever addresses its agents reported around the case
   time (`host_addresses`, every 5 minutes), since DHCP moves PCs; `host_context.host` counts only when no agent
   reported. The case's DHCP hostname (`device_name`) must also match the PC's own name (`host_context.hostname`,
   default `socket.gethostname()`; first label, any case) when both are known: an address can be another
   device's. Measured 2026-10-16 (case #373): the PC and a work laptop share a docking station, so the dock's
   MAC and DHCP address go to whichever machine is docked, and a lookup by the laptop's security agent was given
   the PC's programs until the name check. The alerter also keeps `admin_devices` and `dev_profile.hosts`
   entries for that IP on the PC's current addresses, and logs a warning when the configured IP is out of
   date. An `admin_devices` entry can also be a device identity (`name:<DHCP hostname>` or `mac:<address>`)
   instead of an IP, which is how a phone on a private MAC stays exempt from the router-admin rule.
   Then three more facts from the store: R16 names the likely other end of a remote-control session
   (`name_partner`); an open R48 case on the device raises a digest-level case by one (`vulnkev.DeviceKev`);
   and a host case and a network case its rule names pair up ([Correlation](#components)).
3. **Summarize.** Turn the case into a short "state" in words for Jev.
4. **Ask Jev**, if it's configured and the case is AI-eligible: who on the PC did it (only with
   host context), then the four triage questions.
5. **Route** to alert, digest or log, with a human-readable reason.
6. **Store** the case, summary, verdict, route and reason in SQLite. The shadow judge then records what it would
   do with the case ([Learned judge](#components)); it changes nothing unless auto-close is on.
7. **Notify.** Alerts go out immediately. Digest items go out once a day.

## Components

| Component | Responsibility | Key files |
|---|---|---|
| **Capture** | Zeek turns mirrored packets into JSON protocol logs, with MACs in `conn.log` and hourly rotation. On Windows, Npcap's dumpcap streams into Zeek in WSL. | `deploy/zeek/`, `deploy/docker-compose.yml`, `eval/capture_mirror.sh` |
| **Router syslog** | A UDP listener for the router's syslog (UniFi), with a sender allow-list. It classifies each datagram as a CEF event, an iptables-style firewall line or a system line, and writes `udm.log` beside Zeek's logs: the router's IPS verdicts, admin logins and firewall drops, which the mirror can't see. Accepts and system lines are only counted. | `syslogin.py`, [setup/router-syslog.md](setup/router-syslog.md) |
| **Log reader** | `replay` merges finished logs in time order. `Follower` tails live logs, survives rotation and emits idle ticks, so the digest clock runs on a quiet network; `run` also sends every detector a tick once a minute, records or not, which is how R22 `feed_silence` notices a feed that stopped. The endpoint agents' osquery logs are read the same way (`_type: osquery`), and so is the results log a Fleet server writes (`fleet.results_log`): its records are named `pack/...`, so they get their own type (`fleet_osquery`) and are read per computer. `prune` deletes rotated logs after `zeek_retention_days`. | `zeek.py` |
| **Detectors** | 21 network detector classes that emit 23 case types (one of them, R22 `feed_silence`, watches the feeds themselves), plus the twenty endpoint rules below (43 case types from 41 detectors) and the five long-horizon rules (48 case types in all). Each one is plain code over time windows, per-device baselines, first-seen sets and household prevalence. `Gateways` and `Identity` emit no cases: one learns which address is each LAN's router, the other who is behind each address, for the other rules. | `detectors.py` |
| **Offline feeds** | Tranco top domains, IEEE MAC vendors, iptoasn IP-to-network/country tables, the AdFection / Candiru indicators (`ioc_match`, tiered; pinned to one zero-breach release by SHA-256, so a changed upstream list is read before it can raise always-alert cases), the hosts named in recent public threat reports (`reported_ioc`, R52: collected by a program and changing as reports come out, so it can't be pinned; each row is checked against the popular list and a hit is held to the digest), and the UT1 site categories (advertising, remote control, file hosting, VPN, media, ...; `categories.py`: `new_domain.categories`, `tls_odd.category`, `upload_spike.top_category`, each with its `*_source`). For the endpoint agents' software inventory (#224, the `software` table, `tapwatch software`): CISA's Known Exploited Vulnerabilities catalog, OSV's dump for each Linux release an agent runs (read once a run and cut to the installed source packages: Ubuntu 24.04's 142 MB zip becomes a 33 KB index) and, for the Windows programs it maps (browsers, PDF readers, Java, archivers, Zoom...), NVD's version ranges fetched by CVE id and cached (`vulns.py`). They're downloaded by `update-feeds` and never queried live. Opt-in (`categories: {ai: true}`): a domain the list does not name is put to a small Claude model once as a closed question (which of a fixed label set), the answer cached 30 days in `categories.learned.tsv`, a fact only, never routing and never "is this normal". | `feeds.py`, `categories.py`, `inventory.py`, `vulns.py` |
| **Host context** | For cases on the tapwatch machine: which program held the connection, whether a coding-agent session started it, and what the session transcript shows. | `hostctx.py`, `agents/` |
| **Endpoint rules** | Sixteen host detectors (R17–R21, R23–R29, R36–R39) over the agent's own osquery rows, read as a log source like Zeek's: encoded or download-and-run commands, a document app or browser spawning a shell, temp-folder, LOLBin or badly signed programs connecting out, and a new persistence entry (task, service, startup item, cron job, launch agent) that runs a script, a shell or something from a user folder, a command that removes backups, recovery or logs, turns off Defender or adds an account, a burst of discovery commands, a new browser extension with sensitive access, and on Linux a program from a temporary folder or memory, or a shell, connecting out, or a download-and-run or reverse-shell command (new SSH keys and systemd units count as persistence), a remote-access tool's first start, a tunnel opened into the PC, files sent to a new destination or packed into a password archive, and a persistence or privilege file changed (sudoers, ld.so.preload, shell start-up files, a Windows Startup folder). Cases carry program names, never command lines or paths. An event row that already raised a case can't raise another (remembered 3 days, capped), so the same agent event delivered twice opens one case whatever the PC's address is by then (#303). A connection to the house's own public address doesn't count as going outside. R48 `vuln_kev` reads the agents' daily software snapshots against the downloaded KEV/OSV/NVD data: a digest item per product with a known-exploited bug, closed when the next snapshot shows it patched, and one level up for the device's other digest-level cases while it is open. `FleetAgents` gives each computer enrolled in Fleet its own set of these rules, with its own state, warm-up and learned baselines, keyed by the agent's id; the PC tapwatch runs on stays standalone. | `hostrules.py`, `vulnkev.py`, `deploy/fleet/`, [detections/DESIGN.md](detections/DESIGN.md), [setup/fleet.md](setup/fleet.md) |
| **Daily summaries** | Each night (`summaries.hour`, default 4) `run` closes the finished local day into per-device tables: connections, bytes, active hours, ports and services, and per destination its ASN, country and start times. Only a LAN device's traffic to the internet counts, and hairpin records to the house's own address are skipped as in the pipeline. A day is built twice, the night after and the night after that, since Zeek logs a connection when it ends. `tapwatch summarize` (`--backfill`) runs it by hand. See [State](#state-and-persistence). | `history.py` |
| **Long-horizon rules** | R30 `slow_beacon` (one outside host at a steady 2–72 h interval for 4+ days, from the summaries' contact times), R31 `slow_upload` (100+ MB over 14 days to a destination new to the device, on 7+ days, lopsided, never a spike), R32 `rare_dest` (a network reached with no name that no other device used in 30 days, or a fixed-function device reaching a country its same-role peers never do), R33 `dormant_wake` (back after 14+ watched quiet days, to 3+ networks or a port it never used; a sensor outage is never quiet) and R34 `routine_shift` (active hours, new-port share or daily bytes beyond the device's own leave-one-out normal for 3 days running) read the daily summaries, never raw logs, once a device has 14 watched days. Each device key is its own history (a MAC is not always one machine; `history.rekey` moves a MAC's days to its name where that is safe), and an earlier case under the key's `mac:`/`name:` counterpart counts for dedupe and backing only while the MAC has announced no other name (`same_device_keys`, #326's rule). `run`'s nightly summary thread evaluates them after its days are written and queues the cases; the run loop raises them on the main thread through `Pipeline.handle`, since the pipeline is not thread-safe. Digest, an alert only when another case on the device backs them up within 7 days (`router.long_horizon`); the judge never takes a backed one. `tapwatch longhaul` is the dry run. | `longhaul.py`, [detections/DESIGN.md](detections/DESIGN.md) |
| **Summarizer** | Turns a case into 3–4 sentences: device name and role instead of an IP, numbers as words, and network strings quoted and labelled untrusted. | `summarizer.py` |
| **Triage client** | A single HTTP call per case to Jev (TypeSafe System One), with typed questions: category (choice), severity (score), routine and interrupt (probabilities), plus `who` with host context. The model is pinned, retries back off, and it's stdlib `urllib` only. | `triage.py` |
| **Router** | Decides alert, digest or log from code facts, suppressions and the verdict. It owns every guardrail described below. | `router.py` |
| **Correlation** | A host case and a network case on the same device within five minutes become one story, when the host rule names that network rule as part of its story (`hostrules.PAIRS`; R39 and R48 pair with nothing): each carries the other in its `correlated` facts, the earlier one gets a note, and the router floors the pair (next to an alert the other side is at least a digest item; two digest-or-louder sides make an alert). Measured on the live history: the real pairs sat under five minutes apart, the nearest unrelated cases six and eleven. | `pipeline.py` (`correlate`), [detections/DESIGN.md](detections/DESIGN.md) |
| **Store** | SQLite: cases, verdicts, case workflow, notes, audit trail, suppressions and learned detector state. The schema is additive-only. | `store.py` |
| **Notifiers** | ntfy, Discord, Teams (Adaptive Card), generic webhook and email. Email is the fallback if every push channel fails. Herdr terminal pop-ups are for critical cases. | `notifiers.py` |
| **Case desk** | A server-rendered web UI with no JavaScript. It has a queue, case pages with ±5 min of Zeek evidence, status and disposition, notes, audit, "suppress similar" and per-detector stats. | `ui.py`, `evidence.py` |
| **Explain** | Finds groups of repeat cases that host context marked likely benign (same detector, device, program and destination). It suggests or applies expiring `device_program` suppressions. | `explain.py` |
| **Setup wizard** | `tapwatch init` detects the gateway, this machine, the timezone and the capture path, then writes `config.yaml`, `assets.yaml` and `.env` (mode 600). It never overwrites without `--force`. | `wizard.py` |
| **Services** | systemd *user* units: alerter, case desk, watchdog, plus capture and syslog when asked for. | `service.py` |
| **Doctor** | `tapwatch doctor` checks every part of the install (capture, logs, services, agents, router syslog, channels) and says how to fix what isn't working. | `doctor.py` |
| **Update** | `tapwatch update` moves a checkout to the newest release tag (or `main`, `update.channel`): fetch, install dependencies, self-check, restart what the change needs, then check the services stay up and doctor finds nothing new; any failure or Ctrl-C rolls back. The digest says when a newer release exists; nothing updates by itself. A `vX.Y.Z` tag makes the release and its Windows ZIP (`.github/workflows/release.yml`). | `update.py` |
| **Moving an install** | `deploy/export-state.sh` packs the config, `.env`, database (cases, notes, suppressions, learned baselines) and assets; `tapwatch import-state` takes them over on a fresh install, refusing any other file in the archive and anything that already exists, and lists the settings that named the old computer. | `migrate.py` |
| **Learned judge** | v0.4 (#37). Every disposition writes a training example with the code facts at that moment and who decided (`judge.label_source`: the owner's own closes and closes made at their request count; an AI's own and tapwatch's own closes don't). `judge.eligible` refuses always-alert, code-floored, misused-agent, critical code-only, correlated-alert and recent-true-positive cases, anything ever called a true positive with the same key, and anything without owner precedent: cases on 3 days (not mostly one week), closed on 2 days. Keys are the full host name or program path. After each case is stored, the shadow judge records what it would do at each key width that applies (#353): the exact key on the same device or any device, the site (registrable domain; a tenant of a shared platform such as `x.github.io` never widens, from the PSL's private section) on the same device or any device, and for `new_domain` the kind of site (category plus popularity, never for a random-looking or newly registered name). A true positive on a site blocks its site and category widths for every detector. The benchmark's "which detectors suit the judge" table says per detector why cases were left at the widest width. It never changes a route, status or disposition, and adds no suppressions. `tapwatch judge backfill / examples / replay`. The scorecard (#203, `benchmark.judge`) grades those answers per ISO week, detector and width against the owner's own dispositions (an AI's closes don't count) and counts true positives it would have closed, whoever marked them; a detector qualifies for auto-close at a width with 50 decided would-closes over 4 weeks, 98% agreement and no such true positive (the owner's defaults, `judge.qualify`). **Auto-close (#204) ships off** (`judge.auto_close: false`); with it on, a case is closed only for a detector the owner listed in `judge.auto_close_detectors` at a width it is listed for and qualifies at, and only when it is new, not always-alert, not alert-routed (`judge.auto_close_alerts: false`) and still eligible when the judge acts. It closes as `benign_expected`, actor `judge precedent-1`, with a note naming the precedent, after any alert went out; never a suppression or a route change. The case desk's Undo (per case, or per day on the Judge page) reopens it to investigating with no disposition, audited. Only `run` closes, ten minutes after a case was stored so its pairing partner has arrived; a late partner reopens it. **Back-off (#205):** a judge close or a suggested close later called a true positive (whenever it is labelled), or undoing more than `judge.backoff.max_undo_rate` of its closes in `window_days`, stops auto-close for that detector (`judge_backoff`, audited, in the digest), until it qualifies again both on the cases raised since and over its whole history. The digest lists what it closed, per detector with links. See [After routing](#after-routing). | `judge.py`, `benchmark.py` |
| **Account check** | Opt-in and on demand (`tapwatch accounts`, `tapwatch account-check <case>`): asks the owner's own Google accounts (Drive Activity, YouTube, Gmail metadata; read-only scopes) what was uploaded around an `upload_spike` case to Google. Three outcomes: explained, unexplained, or incomplete. Counts, types, times and sizes only; the alerter never calls it. | `accounts.py`, [setup/account-check.md](setup/account-check.md) |
| **Watchdog** | Every 5 minutes it checks that the capture is up (its unit or a named container), `conn.log` is fresh, the alerter PID is alive and, where its unit is installed, the syslog listener is active. It notifies once on failure and once on recovery. | `eval/watchdog.sh` |
| **Eval harness** | Routes the same cases two ways, rules-only and with Jev, against labelled hosts, and reports what each surfaced, alerted on and cost. `tapwatch selfcheck` runs scripted attack and false-positive shapes through the detectors as configured; `tapwatch benchmark` reports the week-by-week noise rate, Jev agreement, host-context accuracy and the judge's scorecard (`--judge-replay` re-judges every stored case from the examples before it). | `evaluate.py`, `selfcheck.py`, `benchmark.py`, `eval/` |

All Python lives in [`src/tapwatch/`](../src/tapwatch/). [`cli.py`](../src/tapwatch/cli.py) wires
the pieces together for each subcommand.

## Case lifecycle and routing

### The case

A `Case` ([models.py](../src/tapwatch/models.py)) carries:

- the `detector` and `host`
- a `title` written by tapwatch, never by an attacker
- `facts`: numbers and words, used by the summarizer and the router
- `indicators`: attacker-controllable strings such as domains, SNI, DHCP hostnames
- `must_alert`
- `base_severity` (1–5), the rule's own opinion when there's no AI

Two optional facts let code bound the outcome:

| Fact | Set by | Effect |
|---|---|---|
| `min_route: alert` | host context, when the program looks **suspicious** (runs from `/tmp` or a Windows temp folder, its binary was deleted, it's a LOLBin, its command line downloads and runs, its signature is bad) | **Floor.** The case alerts regardless of suppressions or the AI. |
| `max_route: log` / `digest` | detectors, from code-proven facts (beaconing to a popular service other household devices also use is log; to a popular service only this device uses, or to a service that is regular by design such as push notifications, EDR check-ins, NTP and STUN, is digest; uploads to a known cloud-sync or endpoint-security vendor) | **Ceiling.** The AI can lower a case further but can't raise it past this. |
| `host_max_route: digest` | host context, when the program is likely benign but not corroborated | A separate ceiling key, so it never loosens a detector's stricter cap. |

### Who gets asked

```mermaid
flowchart TD
    C["New case"] --> MA{"must_alert?"}
    MA -->|yes| A1["ALERT<br/>never sent to Jev,<br/>can't be suppressed"]
    MA -->|no| CO{"detector in CODE_ONLY?"}
    CO -->|yes| R["routed by code<br/>(base severity)"]
    CO -->|no| SUP{"matches a<br/>suppression?"}
    SUP -->|yes| L1["LOG (Jev not called)"]
    SUP -->|no| J["Jev triage"]
```

- **Always-alert (`must_alert`)**: threat-list (IOC) hits (`ioc_match`; not `reported_ioc`, whose list nobody reads first), Suricata severity-1 alerts, internet
  exposure (`exposure`), rogue DHCP, takeover channels of type callback (webhook catchers, OAST)
  and file drop (paste and upload sites), router admin logins from a new user and source pair or
  after repeated failures (`udm_admin`), router IPS matches rated high or critical that
  weren't blocked, and the endpoint rules' shapes with no benign reading on a home PC (for example an
  encoded command in a hidden window, certutil connecting out, shadow copies deleted, `/etc/ld.so.preload`
  gaining content, or a remote-access tool or tunnel started from a temp folder).
- **Code-only (`router.CODE_ONLY`)**: `new_domain`, `mgmt_access`, `cleartext_auth`, `takeover`,
  `dns_bypass`, `upload_stopped`, `feed_silence`, `udm_admin`, `tls_odd`, `reported_ioc`, the endpoint rules R17–R21, R23–R29 and R36–R39
  (`hostrules.py`: `host_encoded_cmd`, `host_app_shell`, `host_temp_exec`, `host_lolbin`, `host_bad_sig`, `host_persist`, `host_destructive`, `host_recon`, `host_extension`, `host_linux_connect`, `host_linux_cmd`, `host_lsass`, `host_rmm`, `host_tunnel`, `host_staging`, `host_fim`), R48 `vuln_kev`, and the long-horizon R30 `slow_beacon`, R31 `slow_upload`, R32 `rare_dest`, R33 `dormant_wake` and R34 `routine_shift`.
  These are rules where the fact *is* the verdict, or where the question would be "is this destination
  (or program) normal?", which is Jev's measured weak spot. The comments in `router.py` record the
  measurement behind each one.
- **Everything else** is AI-assisted when a key is configured. Without one, everything is
  routed by code.

### The routing order

`router.route()` applies these checks in order. The first match wins, and then floors and caps
apply:

| # | Check | Result |
|---|---|---|
| 1 | `must_alert` | **ALERT** ("always-alert rule") |
| 2 | Code says a coding agent was misused (see [host context](#host-context-and-agent-awareness)) | **ALERT**, checked *before* suppressions, so an attacker can't hide behind a pattern the owner muted |
| 3 | A suppression rule matched | **LOG**, and the case is stored already closed as `benign_expected` with the rule in a note |
| 4 | Code corroborates that it was the owner's own agent work, and Jev doesn't disagree | **LOG** |
| 5 | No verdict (rules-only, or Jev failed) | base severity ≥ 4 → ALERT, ≥ 2 → DIGEST, else LOG |
| 6 | Jev unsure (`unknown`, or category confidence < 0.6) | **DIGEST** ("needs a human look") |
| 7 | Jev says interrupt (P ≥ 0.7) at severity ≥ 2.5/4 | **ALERT** only if category confidence ≥ **0.75**, else DIGEST |
| 8 | Jev says benign and routine (≥ 0.8, confidence ≥ 0.8, base severity < 4) | **LOG** |
| 9 | Anything else | **DIGEST** |

Then:

- **The floor** (`min_route: alert`) promotes anything that isn't already an alert.
- **The ceilings** (`max_route`, `host_max_route`) pull the result down to the lowest cap. They
  never apply to `must_alert` cases or when code saw agent misuse.
- **The learning period** (`learning_days`, default 3) turns an alert into a digest item while the
  install is younger than that: the windowed detectors have no warm-up and the prevalence caps need
  days of history (day one at home: 50 alerts, then 5, then 3). Never for `must_alert`, agent misuse
  or the `min_route` floor. The clock is the warm-up start, which survives restarts.
- **The long-horizon step** (R30–R34): digest, raised to an alert only when another case on the same device backs
  it up within 7 days (a threat-list hit, or a host or short-window case to the same name or address at digest or
  louder; `backed_by`). A suppression, a code ceiling and the learning period still win.
- **The owner-likely hold** turns an alert into a digest item when an attended agent session made
  the connection and Jev reads it as the owner's work (≥ 0.8). It never logs the case away.

All thresholds are configurable under `thresholds:`. The 0.75 alert bar comes from the eval:
real C2 scored 0.78–0.99, and a game launcher's update check scored 0.60–0.61
([RESULTS.md](../eval/RESULTS.md)).

**Critical** cases also get a Herdr terminal pop-up: always-alert, agent misuse, code-only alerts
at severity 4 or higher, and AI-routed alerts that Jev rates at least 3.5/4.

### After routing

Each case has a workflow status (`new` → `investigating` → `closed`, and it can be reopened) and a
disposition (`true_positive`, `false_positive` or `benign_expected`). Every change is written to
the audit trail. Suppressions are scoped to a device + indicator, an indicator on any device, a
device + any host under the indicator's registrable domain, that domain on any device, a port, or a
device + program (with host context). Each needs a reason and can expire. "Device" means the
device identity (`name:<DHCP hostname>`, else `mac:<address>`, else the IP, from the Identity
detector), so a rule follows a laptop between addresses; rules made before that are keyed by IP
and still match it, as do rules made under the device's MAC before its DHCP name was learned, while that MAC has never carried another name (a dock or USB adapter moves between computers). A host
case names the PC by the address its agent picked; when Zeek knows no MAC there, the PC's other
reported addresses name the device, if they all agree (`Pipeline.identify`). WSL's mirrored-mode
address (10.255.255.254) is never a PC's host: every such PC shares it. A case that matches a rule
arrives closed as `benign_expected` (logged, counted in the stats, not queued).
`match_suppression` never matches a `must_alert` case, and the router checks that too.

**The judge's auto-close is off by default** and changes nothing above when off. The shadow judge still records,
for every new case, what it would do (#202). To let it close cases, the owner sets `judge.auto_close: true` and
names detectors in `judge.auto_close_detectors`: `[new_domain]` closes at the same-device precedent width only,
and `{new_domain: [device, any_device]}` lets the wider width close too. Even then a detector closes nothing until
its scorecard row on the stats page says it qualifies at that width (`judge.qualify`, defaults 50 decided
would-closes in 4 ISO weeks, 98% agreement, no true positive it would have closed).

Why an allow-list on top of the scorecard: qualifying is computed from data and can change without anyone looking.
A detector could cross the bar overnight, and a new detector or a wider key could start closing cases the owner
never decided to hand over. With the list, every expansion of what the judge may close is a config change the owner
made. The scorecard can only narrow it, by not qualifying or by backing off. Neither control alone can turn closing on.

Only `tapwatch run` may close: replay, eval and a one-off digest build their pipeline with auto-close forced off. A
mistake in the `judge:` section never turns closing on and never stops `run`. A value of the wrong type, `true`
where a list of widths belongs, or a bare string for the list each keep auto-close off, with the reason in the log,
on the Judge page and in `tapwatch judge closed`. An empty, false or null entry switches that one detector off.

`run`'s minute tick considers a case once, ten minutes after it was stored (`judge.SETTLE_S`, two pairing windows):
pairing joins a host and a network case within five minutes, and a connection is logged when it ends, so a partner
can be stored minutes later. A case with a digest-or-louder partner stays open. If a partner arrives after the
close anyway, `link_cases` reopens the case (`undone_how: evidence`, not counted against the judge). An alert-routed
case closes only with `auto_close_alerts`, only after its alert was delivered (`alert_delivered`), and never when
`router.critical` says it is critical. The close is one conditional write: if the owner moved or labelled the case
while the judge looked, the judge's write loses. It is audited like `update_case`, with actor `judge precedent-1`
and a note naming the precedent cases. Its closes never become training examples: `label_source` maps any actor containing "judge" to
nothing. They never count as scorecard agreement either, because the scorecard counts only the owner's own
dispositions. The other stats leave them out too: the weekly noise rate, Jev agreement, host-context accuracy and
the stats tiles read `store.OWNER_DISPOSITION`, and the judge's closes get a tile of their own. A digest case it
closed is not listed in the digest as one to read. The digest's "What the judge closed" section counts those closes
per detector instead, with links. Undo is one button on the case page, or one per day on the desk's Judge page, or
`tapwatch judge undo N`: back to `investigating` with no disposition, audited. Undoing, reopening or calling one of
its closes a true positive is counted against the judge (`judge_closures.undone_how`). Back-off then stops a
detector on its own (`judge_backoff`) when one of these happens, timed by when the owner acted, not when the case
happened:

- a close it made is called a true positive, however old the close;
- a case it only suggested closing is called a true positive (the only label that disagrees with "noise"), however
  old the case;
- more than `max_undo_rate` (2%) of its closes are undone within `judge.backoff.window_days` (14), which is any undo
  among fewer than 50.

The next digest says so. A backed-off detector resumes only when it qualifies again, measured the way closing is
decided: on the cases raised since it stopped, alone (a fresh window of four ISO weeks and 50 owner decisions at the
default bar), and over its whole history. A true positive in that history keeps it off at the default bar. The
Judge page and `tapwatch judge closed` say, per detector, whether it is closing, and if not, which of these is missing.

## Host context and agent-awareness

A network sensor can't tell the owner's coding agent from an attacker using the same machine.
When the case is on the tapwatch machine, `hostctx.py` asks the machine itself
(Linux/WSL and macOS with full markers; Windows with process names and code signatures only).

The rows are the PC's connections and lookups within 180 s either side of the case. When the case's destination
is known (the detector's own `dests` fact, its indicators, or the addresses the PC's own lookups of them returned in the window) only that
destination's connections are its context (`host_scoped`; lookups narrow to its names the same way, `host_lookups_scoped`); a case that names nothing, or whose destination has no
row in the window, gets the whole window. Measured 2026-10-17, case #413: a temp-folder test program
connecting elsewhere in the same window was attributed to an eff.org case and escalated it to alert.

| Fact | Source | Kind |
|---|---|---|
| Program holding the connection, its path, parent, redacted command line, on-disk state, container | live osquery (cases under 10 min old) + the agent's 1-minute `outbound_connections_ctx` history | **process proof** |
| Windows: the program behind every connection and DNS lookup, however short, with its parent and command-line signals (encoded, download-and-run...) | Sysmon events 1, 3 and 22, collected by the osquery service (`sysmon_events`) | **process proof** |
| Linux/WSL: the program behind every outgoing connection, however short, with its parent and Claude/Herdr/SSH markers | osquery's eBPF publisher (`bpf_connections`, flags in `agents/config/linux.flags`) | **process proof** |
| Linux/WSL: a connection whose process had already exited when osquery read its environment (a one-second `curl` from an agent's shell: no markers, no parent name; measured 2026-10-15) is credited to the nearest ancestor that still carries markers, walking pid -> parent through the eBPF exec events; when the chain ends at the `claude` binary with no markers (osquery's eBPF rows carry thread ids, which have no environment row; measured 2026-10-16), the connection is still the agent's and the transcript that named the destination supplies the session | `bpf_process_events` (program starts: pid, parent, path; no command lines) + the rows of the running `claude` process, with markers or not, or its exec event alone when the agent started within the hour the index covers (`host_inherited`) | **process proof** (uncorroborated when no marker reached) |
| A DNS lookup made through a proxy (WSL's) or a resolver Windows doesn't see (Chrome's own): the program that connected to one of its answers within 30 s | Zeek DNS answers + the connection owners above (`host_lookups_followed`) | **inferred** |
| Started by a Claude Code session, attended, interactive entrypoint | `CLAUDE_CODE_*` environment markers on the process (they survive reparenting) | **process proof** |
| Started from the owner's Herdr terminal, or from an SSH login | `HERDR_PANE_ID`, `SSH_CONNECTION` markers | **process proof** |
| Agent ran a command naming the destination; minutes since the owner's prompt | that session's transcript, matched by the destination's names (`host_matched_by`); its addresses are the needle only when the case has no name at all | context |
| The owner's prompt named the destination | that session's transcript | context |
| The agent read web content (WebFetch, WebSearch, browser tools) between the prompt and the command | that session's transcript | context |

Code reaches its own verdict (`hostctx.verdict`):

| Verdict | When | Routing effect |
|---|---|---|
| `agent_misused` | The session was unattended or SSH-driven, **or** the agent read web content and then acted on a destination the owner never named | ALERT, ahead of suppressions |
| `owner_using_agent` (corroborated) | An attended interactive session made it **and** the owner's prompt named the destination; **or** the exec chain ends at the agent's binary with no markers (attendance unknown, the session a best guess: `host_session_guessed`) and the owner's own prompt named the destination **by name**, with no outside content read in between | LOG, unless Jev disagrees. The chain-only form still lists "attendance could not be read" as a risk, so Jev's misuse vote can still alert it |
| `owner_using_agent` (uncorroborated) | The chain-only form where the transcript matched only by address (the case had no name), or the agent read outside content between the prompt and the command | normal routing; never lowered on this alone |
| `agent_unconfirmed` | An agent did it, but nothing proves the owner asked | normal routing. Jev can hold an alert to the digest, never log it |
| `other_program` / `unknown` | No agent session involved, or nothing matched | normal routing, plus the program floor/cap |

**Process proof vs transcript context.** If no process can be tied to the connection (osquery
missing, or the connection too short to see), tapwatch still searches recent transcripts. A
transcript match is shown to Jev as context but **never feeds code's verdict** (`transcript_only`).
A transcript that merely mentions a destination doesn't prove the agent made the connection.
The parent-chain walk keeps a short connection on the process-proof side: the session is read from a running
process's environment, not guessed from timing, so `host_who` and the transcript lookup work as for a marker-bearing row.

**Why the chain-only path can be corroborated.** Measured on the live box 2026-10-16/17: of 84 cases with
host context, 79 named the program, 66 were `other_program`, 14 `agent_unconfirmed`, and none a corroborated
`owner_using_agent`. The markers (attended, entrypoint) live only on the agent's short-lived child shells,
never on the `claude` process or its threads, so the marker path is unreachable in practice and the chain-only
path is the one real cases take. The owner typing the destination's name in their own prompt is stronger
evidence that a person was present than a marker is, so that prompt corroborates the chain-only verdict.
Attendance stays unknown and the summary says so; the session id stays a best guess.

**Names before addresses.** Transcripts are matched against the destination's names and base domains; its IP
addresses are the needle only when the case has no name at all, and `host_matched_by` says which was used. Case
#379 (www.ietf.org, 2026-10-17) was matched to the wrong transcript because that session had mentioned a shared
Cloudflare address, never the site. A name match cannot be a shared-address coincidence, so only a name match
corroborates; an address match is reported to Jev as such and never lowers a case.

**Why Jev's misuse vote needs a code-seen risk.** Jev answers a `who` question and only sees
code's facts as sentences. Its `agent_misused` answer counts only if all three hold:

1. code tied the connection to an agent session (process proof)
2. Jev's confidence is ≥ 0.6
3. code itself saw at least one risk: unattended, not in the owner's terminal, a prompt ≥ 30 min
   old, or outside content read first

With no risk on record, Jev would be guessing. The docstrings in `router.py` cite the two real
cases that set these rules: a voice call escalated on transcript-only facts, and the owner's own
attended `git push` that Jev called misused at 0.93.

**Proof needs the owner to name the destination.** An early rule ("the agent acted within 30
minutes of a prompt") confirmed an orphaned `curl` as owner work. Injected instructions can also
arrive through files and tool output, which aren't tracked as outside content, so timing alone
isn't proof.

## State and persistence

Per-device baselines (known domains, admin-port pairs, odd ports, hourly profiles, IoT drift, TLS
oddities, DNS bypass, beaconing's reported set) are keyed on the **device identity** from the
`Identity` detector: `name:<DHCP hostname>`, else `mac:<address>`, else the IP. A laptop keeps its
baselines across a dock swap or a DHCP change, and a different machine on that address doesn't
inherit them. Entries recorded under an IP before its identity was known move under the identity
when it is (`Detector.dev_key`). Cases still name the address the device was on.

Everything lives in one SQLite file (`db_path`, default `tapwatch.db`):

| Table | Holds |
|---|---|
| `cases` | key, first and last seen, hits, detector, host, title, facts, indicators, the summary sent to Jev, verdict, route, reason, status, disposition |
| `detector_state` | learned baselines and first-seen sets, one JSON row per detector |
| `notes`, `audit` | the case workflow and who changed what |
| `suppressions` | scope, reason, expiry, hit count |
| `software`, `agents` | each endpoint agent's latest software snapshot and the OS it reports, for R48 and `tapwatch software` |
| `device_day`, `device_day_dest`, `summary_days` | per-device daily summaries for the 30-day rules (#193, `history.py`): each device's connections, bytes, active hours, ports and services per local day, and per destination (base domain or address) and port its ASN, country, bytes and up to 48 start times; `summary_days` says which days were read and over how many hours. A MAC with no name yet takes the one DHCP name it announced, on two days or more and no other, in the 30 days around the day; once it announces one, its `mac:` days within two days of a named lease move to it, so a device keeps one history without an older run of days (perhaps another computer on the same dock) being renamed. `run` builds the day just finished each night, `tapwatch summarize --backfill` the last 30 days; kept 90 days (`summaries.retention_days`) |

- **Learned state survives restarts.** Each detector lists its learned attributes in `PERSIST`
  (sliding windows are left out on purpose, except beaconing's beat times: a slow heartbeat needs hours of
  watching and the alerter restarts on every deploy). `run` restores them at start, saves every 10 minutes,
  and saves again on SIGTERM. All detectors are saved in one transaction. A detector whose saved
  shape no longer fits starts fresh instead of crashing. The 24 h warmup start is saved too.
- **Additive-only schema.** Migrations only add columns and tables, so an older `run` can keep
  writing while a newer `ui` migrates.
- **One alerter.** `run` holds an exclusive `flock` on `<db>.run.lock`, so two alerters can never
  double-send.
- **Logs** are Zeek's own rotated JSON files. Case evidence is read from them on demand by binary
  search on timestamps (`evidence.py`). Nothing is copied into the database, except the daily summaries
  above, which keep 90 days of per-device totals after the logs themselves are pruned at 30.

## Security and privacy model

tapwatch treats everything from the network as hostile and keeps the household's data local.

**What leaves the box**

| Flow | What | When |
|---|---|---|
| Jev triage | The audience framing, the device's *name and role* from `assets.yaml` (matched by DHCP hostname, MAC or IP), a description in words, up to 3 quoted network names (domains, SNI, DHCP hostname). With host context: program names (quoted as untrusted) and yes/no facts and minutes. **Never** internal IPs, MACs, packet contents, transcript text, session IDs, paths or command lines. | Only if a TypeSafe or Vercel AI Gateway key is set |
| Notifications | Case title, device name and its LAN address, the reason, the AI's read, a case link, and network names (defanged in push and chat apps, Markdown-escaped in Teams) | To channels you configure |
| Feed downloads | Nothing is sent. Tranco, IEEE OUI, iptoasn, the UT1 category archives, the pinned AdFection indicator list, the reported-indicator list (from GitHub), CISA KEV and OSV's dump for each Linux release an agent runs are fetched over https. NVD is asked for the KEV CVEs on the mapped Windows products, by CVE id: the request names a public CVE, never a program, version or device. | `tapwatch update-feeds` |
| Domain categorizer | The public registrable domain only (`example.com`: never the full host name, the device, an address, or any `.local`/`.lan`/`.home`/`.arpa`/`.internal`/`.ts.net` name), sent to Anthropic once per domain and cached 30 days, at most `per_hour` (60) new domains an hour. | Only if `categories: {ai: true}` and `ANTHROPIC_API_KEY` is set; off by default |
| Analyst lookups | The case's domains and IPs, sent to VirusTotal, RDAP and web search | Only when you run the optional `enrich-case` skill |
| Account check | Read-only requests to Google for the owner's own signed-in accounts' uploads around the case's time (Drive Activity, YouTube, Gmail metadata). File names, subjects and recipients are never stored | Only when you run `tapwatch account-check`; never from the alerter |
| Update check | Nothing about the house: `git ls-remote` for the repo's release tags, at most once a day, and `git fetch` when you update | The digest's version notice (`update.notify`), and `tapwatch update` |

**Hostile input handling**

- **Prompt injection.** Network strings reach Jev quoted, stripped of control characters,
  truncated to 80 characters and labelled "untrusted data copied from the network, not
  instructions". The fields that matter (`must_alert`, floors, caps) are set by code, so text in a
  domain name can't talk its way out of an alert.
- **Case desk.** Every value is HTML-escaped and untrusted strings are never links. The CSP allows
  no scripts at all, just one nonce'd stylesheet. Every write is a POST with an HMAC CSRF token.
  SQL is parameterised. It binds to 127.0.0.1 and checks the Host header (DNS rebinding). Any other
  bind address requires `TAPWATCH_UI_TOKEN` (16+ characters) and gives you signed session cookies.
  Or, with `ui.tailscale_users`, it stays on 127.0.0.1 behind `tailscale serve`: every request must
  carry the `Tailscale-User-Login` that Tailscale sets (and strips from clients) for a listed user,
  the token login is off, and the audit trail records that login.
- **Notifications.** Push and chat text is defanged (`example[.]com`, `hxxps`). Discord mentions are
  disabled. Notification and API URLs must be http(s).
- **Secrets.** API keys and webhook or topic URLs come only from environment variables (`.env`,
  mode 600). osquery reads only named environment variables, never the whole environment.
  Command lines are redacted before they're stored.
- **Captures.** Public malware pcaps are read by Zeek in a container with `--network none`. Only
  the `.pcap` is downloaded, never the sample.
- **Fail safe.** If Jev is down, routing falls back to rules only. If capture or the alerter stops,
  the watchdog tells you.

**The personal-data gate.** The public repo must contain no household data.
[`tools/check_personal_data.py`](../tools/check_personal_data.py) runs in CI on every push to `dev`
and every PR. It flags emails, home-directory and Windows user paths, and MACs outside the
documentation and test ranges. Locally it also reads a gitignored `.personal-denylist` (one regex
per line) of the owner's own hostnames, addresses and names. Tests use documentation address
ranges (RFC 5737, RFC 7042). See [SECURITY.md](../SECURITY.md) for reporting.

### What runs on the endpoints

The network side installs nothing on the devices it watches. The **endpoint agent** is the one
exception, and it's optional: it goes only on computers the owner chooses (`agents/`).

| | What it does |
|---|---|
| **Installs** | osquery from each platform's package manager (winget, Homebrew, osquery's apt/dnf repo); the silent Windows installer for deployment tools, or a PC where winget isn't ready, uses osquery's official MSI pinned by its SHA-256. On Windows, also Sysmon, downloaded from Microsoft and refused unless its Authenticode signature is Microsoft's (on Windows 11 26H2 and later, Windows' built-in Sysmon, which needs one restart). Both need admin rights once and run as system services (root/SYSTEM). |
| **Collects** | Scheduled osquery queries ([osquery.conf](../agents/config/osquery.conf)): which program holds which outside connection, listening ports, persistence (startup items, services, scheduled tasks, cron, launchd), browser extensions, logged-in users, installed software and, on Linux, changes to persistence and privilege files. Command lines are reduced to yes/no signals on the PC; the line itself is kept only when a suspicious-command signal fires (R17, R24, R28), never for tunnels or staging, whose lines carry tokens and passwords. Sysmon records process starts, network connections, DNS lookups, lsass access and Startup-folder files in the Windows event log. |
| **Writes** | Standalone mode: a local results log only, nothing sent anywhere. On Linux and macOS the log is mode `0644` so tapwatch can read it without root. Fleet mode sends results to the owner's own Fleet server (`deploy/fleet`, [setup/fleet.md](setup/fleet.md)), which writes them to the log tapwatch reads as `fleet.results_log`, and the enrol secret is readable only by SYSTEM/Administrators or root. |
| **Removes** | `uninstall.cmd` / `uninstall.sh` stop and remove the services and the agent's files. |

Installing it on someone else's computer needs their consent, and never on a work-managed device
(MDM, Intune or an EDR). The checklist is in [agents/README.md](../agents/README.md#installing-on-someone-elses-computer).

## Deployment

| Path | How | What runs |
|---|---|---|
| **Linux + Docker** | `TAP_IFACE=<nic> docker compose -f deploy/docker-compose.yml up -d --build` | `zeek` (Zeek 9.0 LTS with Debian's fixes, `deploy/zeek/Dockerfile`; host network, hourly rotation), `tapwatch` (alerter), `ui` (published on 127.0.0.1:8765). Profiles: `syslog` (UDP 5514) and `ids` (Suricata). Restart policies keep them up. The image runs as a non-root user. |
| **Linux without Docker, or WSL** | `tapwatch service install --zeek-dir <dir> [--capture-iface <npcap-if>] [--syslog]` | systemd **user** units (no root): `tapwatch-alerter`, `tapwatch-ui`, `tapwatch-watchdog`, plus `tapwatch-capture` and `tapwatch-syslog` when asked. `--dry-run` prints them. Needs `loginctl enable-linger` to survive logout. |
| **Windows PC** | Npcap captures on Windows, everything else in WSL. `deploy/windows/keep-alive.ps1` keeps WSL running without admin rights. | Same as above, with the capture unit. See [setup/windows.md](setup/windows.md). |
| **Fleet server (optional)** | `docker compose -f deploy/fleet/docker-compose.yml --env-file deploy/fleet/.env up -d` on the tapwatch box; agents enroll with the bundle `deploy/fleet/agent-bundle.sh` builds | Fleet, MySQL and Redis, on 127.0.0.1. See [setup/fleet.md](setup/fleet.md). |

The Windows, systemd and Omarchy installs are git checkouts, so `tapwatch update` moves them to the newest release and
back if anything fails. The Docker image has no checkout: `git pull` and `docker compose up -d --build` instead.
Moving to a new computer is `deploy/export-state.sh` on the old one and `tapwatch import-state` (or the Windows
installer) on the new one.

Prerequisites: a managed switch that can mirror the router port ([setup/mirror-port.md](setup/mirror-port.md)),
and a spare NIC for the mirror. The endpoint agents ([agents/](../agents/README.md)) install osquery
(and Sysmon on Windows). They're optional, and only needed for host context.

The watchdog ships as a systemd unit. It checks the capture where it can name it: the `tapwatch-capture` unit on
the Npcap/WSL path, or the container named by `TAPWATCH_CAPTURE_CONTAINER` in the environment or `.env` (compose:
`<project>-zeek-1`, for a watchdog run by hand or from your own unit; compose itself has none); elsewhere a
fresh `conn.log` is the capture check. R22 (`feed_silence`) watches every feed from inside the alerter as well.

## Testing and evaluation

**Unit and integration tests**: about 710 pytest tests in [`tests/`](../tests/). They cover each detector
(including expected false positives), routing guardrails, host-context verdicts against synthetic
osquery logs and transcripts, the pipeline end to end, the case workflow, UI sessions, URL-scheme
checks, syslog parsing, feeds and the wizard. Fixtures use documentation address ranges.

**CI** ([.github/workflows](../.github/workflows)):

| Workflow | Runs on | Does |
|---|---|---|
| `tests.yml` | push to `dev`, PR into `main` | personal-data gate and `ruff check src tests tools` (Python 3.12), `pytest` on Python 3.10–3.14 |
| `sast.yml` | push and PR to `main`, weekly | Semgrep: `p/security-audit`, `p/secrets`, `p/python`, `p/dockerfile` |
| `deps.yml` | PR into `main` | Trivy filesystem scan, fails on fixable HIGH or CRITICAL |
| `release.yml` | a `vX.Y.Z` tag | the GitHub release, with notes from the merged PRs and the Windows installer ZIP |

Actions are pinned to commit SHAs. Dependabot opens PRs against `dev`.

**Eval** ([eval/RESULTS.md](../eval/RESULTS.md)): `tapwatch eval` replays Zeek logs and routes every
case both rules-only and with Jev, scored against labelled hosts. The table is the 2026-10-13 run; the 2026-10-15
re-run after the noise review alerted on 1/7 rules-only and 2/7 with Jev (FluBot is now held at digest by design),
with 10 home items to read and 1 false alert rules-only, 2 with Jev (RESULTS.md has why).

| | Rules only | With Jev |
|---|---|---|
| Infected hosts surfaced (6 public Stratosphere captures) | 4 / 7 | 4 / 7 |
| Infected hosts **alerted** | 2 / 7 | **4 / 7** |
| Benign home night (14 h, ~20 devices): digest items | 8 | 8 |
| Benign home night: false alerts | 0 | **0** |
| Jev cost for all of the above | | $0.0008 |

Jev's measured value is **promotion**: it turned the HtBot and FluBot beacons from digest items
into alerts. The three misses have network footprints of 9–55 connections. The sample is small
(six captures, one home), so treat it as a sanity check, not a benchmark. RESULTS.md has the
caveats and the tuning history: from 26 items and 4 false alerts down to 8 items and 0 false alerts.

## Key design decisions

| # | Decision | Why | Trade-off |
|---|---|---|---|
| 1 | **Passive mirror port first; endpoint agents optional, not inline** | It sees devices that can't run agents and can't break the network. On computers, an optional osquery agent adds what the wire can't show. | Encrypted payloads are opaque, and small-footprint malware (9–55 connections) goes unseen on the wire. The agent only partly closes that gap, and it's software installed with admin rights. |
| 2 | **Streaming Python detectors over Zeek JSON, not a SIEM or DuckDB** | Small enough for a mini PC, state is cheap, and rules are readable code with tests. The SQL and Sigma files in `docs/detections/rules/` are the hunt-and-spec versions. | Each rule is code, so there's no ad-hoc query language. |
| 3 | **Code computes facts; the AI judges behaviour from words** | Jev's documented weak spots are arithmetic, counting, IPs and timestamps, and it was measured unable to judge whether a domain is "normal". | Detectors need careful fact design, and the AI is only as good as the summary. |
| 4 | **Always-alert rules and code-proven floors and ceilings** | An injected domain name, or a confident model, must never silence proven danger or escalate proven benign traffic. | Some always-alert noise has to be fixed in the rule, since it can't be suppressed. |
| 5 | **A high confidence bar (0.75) for an AI-only alert** | Chosen from measured scores: C2 0.78–0.99, a game launcher 0.60–0.61. | The margin above FluBot is thin. It's configurable. |
| 6 | **Typed questions (choice, score, probability) over free text** | Answers are machine-checkable and threshold-able, with no output parsing. | Each new judgment needs a new question design and a re-measurement. |
| 7 | **Process proof beats transcript context; owner proof needs a named destination** | Based on two real misroutes (#63, #64) and an orphaned `curl` that timing wrongly confirmed. | Some genuine owner work stays at digest. |
| 8 | **SQLite, additive-only schema, single-instance lock** | Zero-ops, safe concurrent reads by the UI, and no double-sending. | Single box, single writer. |
| 9 | **Standard-library only (plus PyYAML), and a UI without JavaScript** | A small attack surface and supply chain. A strict CSP is easy when there are no scripts. | A plainer UI. |
| 10 | **Model version pinned (`jev-1.13.0`)** | `jev-latest` would silently change routing. | Upgrades are deliberate and need a re-run eval. |

## Extension points

**Adding a detector** (the full checklist is in [CONTRIBUTING.md](../CONTRIBUTING.md)):

1. **Spec it** in [detections/DESIGN.md](detections/DESIGN.md): the threat, the fields it reads,
   the logic, the baseline, expected false positives, and how to test it safely.
2. **Implement it** in `detectors.py` as a `Detector` subclass with a `name`, a `feed(rec) -> list[Case]`
   (and `flush()` if it buffers), and `PERSIST` for anything it learns. Records carry a `_type` (`conn`,
   `dns`, `ssl`, `http`, `dhcp`, `ftp`, `udm`, `eve`). Use the shared `Warmup` for first-seen logic.
3. **Register it** in `detectors.build()`, with config from `detectors.<name>` in `config.yaml`.
4. **Decide routing**: `must_alert=True` for proven danger, add it to `router.CODE_ONLY` when the fact
   is the verdict, or leave it AI-assisted. Set `max_route` when code can prove a ceiling.
5. **Describe it for Jev**: add a branch to `summarizer._observed()` that states the facts in words,
   with no IPs and with comparisons. Don't ask Jev whether a destination is normal.
6. **Test and measure**: unit tests, including the expected false positives, then `tapwatch eval` on a
   synthetic or public capture, and the noise on benign traffic.

**Other seams:**

- **A notifier**: a `post_*` function and an entry in `Notifier.send`.
- **A log source**: a file name in `zeek.LOG_TYPES`. `syslogin.py` is the worked example; the endpoint
  agent's osquery logs are read the same way (`_type: osquery`), and `hostrules.py` is the detector
  base for rules over them.
- **An AI provider**: anything that speaks the System One API shape. `triage.JevClient` takes a `url`.
