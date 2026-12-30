"""`tapwatch lookback`: did anything here contact a listed host in the logs we still have?

The detectors read traffic as it happens, against the lists as they stand. A report published today can name a host a
device contacted last week, and only the rotated Zeek logs (`zeek_retention_days`, 30) still know. The daily summaries
(history.py) can't answer it: they keep a destination's base domain, and nothing for a lookup without a connection.

Reads only, stores nothing, sends nothing. The one field that matters is cut out of each line with a regex and only a
matching line is parsed as JSON: 30 home days (31.8 million records, 15 GB) took 36 s on 2026-12-29.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import detectors as det
from . import zeek

FIELDS = {"dns": re.compile(rb'"query":"([^"]+)"'), "ssl": re.compile(rb'"server_name":"([^"]+)"'),
          "conn": re.compile(rb'"id\.resp_h":"([^"]+)"')}
UID = re.compile(rb'"uid":"([^"]+)"')


@dataclass
class Hit:
    """One device's contacts with one listed entry."""
    device: str          # its MAC on the connection when the logs have it, else the address it had then
    entry: str
    first: float
    last: float
    count: int = 0
    kinds: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)       # the device's addresses at the time


def _matching(path, kind: str, wanted, wanted_uids: set[bytes]) -> Iterable[tuple[dict, bool]]:
    """(record, is a contact) for each line that names a listed host, or carries a uid already matched."""
    seen: dict[bytes, bool] = {}
    with path.open("rb") as fh:
        for line in fh:
            m = FIELDS[kind].search(line)
            if m is None:
                continue
            hit = seen.get(m[1])
            if hit is None:
                hit = seen[m[1]] = wanted(m[1].decode("utf-8", "replace"))
            if not hit and not (wanted_uids and (u := UID.search(line)) and u[1] in wanted_uids):
                continue
            try:
                rec = json.loads(line)
            except ValueError:      # the line Zeek is still writing
                continue
            rec["_type"] = kind
            yield rec, hit


def scan(log_dirs, ips: set[str], domains: set[str], since: float, until: float) -> list[Hit]:
    """Every (device, listed entry) contact between `since` and `until`, newest first."""
    found: list[tuple[dict, str, str]] = []       # (record, entry, kind of contact)
    macs: dict[str, str] = {}                     # uid -> the device's MAC, which only conn.log carries
    uids: set[bytes] = set()
    for kind in ("dns", "ssl", "conn"):           # conn last: it names the devices behind the other two
        wanted = ips.__contains__ if kind == "conn" else lambda name: det.listed_name(name, domains) is not None
        for files, _ in zeek.replay_files(log_dirs, {f"{kind}.log"}, (since, until)):
            for path in files:
                for rec, hit in _matching(path, kind, wanted, uids if kind == "conn" else set()):
                    if kind == "conn" and det.mac_ok(mac := (rec.get("orig_l2_addr") or "").lower()):
                        macs[rec.get("uid", "")] = mac
                    if hit and since <= rec.get("ts", 0.0) < until and not det.hairpin(rec) \
                            and (contact := det.listed_contact(rec, ips, domains)):
                        found.append((rec, contact[1], contact[2]))
                        uids.add(rec.get("uid", "").encode())
    out: dict[tuple[str, str], Hit] = {}
    for rec, entry, what in found:
        device, ts = macs.get(rec.get("uid", "")) or rec["id.orig_h"], rec["ts"]
        h = out.setdefault((device, entry), Hit(device, entry, ts, ts))
        h.first, h.last, h.count = min(h.first, ts), max(h.last, ts), h.count + 1
        h.kinds.add(what)
        h.hosts.add(rec["id.orig_h"])
    return sorted(out.values(), key=lambda h: -h.last)


def names(log_dirs, macs: set[str], since: float, until: float) -> dict[str, str]:
    """MAC -> the last DHCP name it announced, for the devices in the report."""
    out = {}
    if macs:
        for rec in zeek.replay(log_dirs, {"dhcp.log"}, (since, until)):
            if rec.get("host_name") and (mac := (rec.get("mac") or "").lower()) in macs:
                out[mac] = rec["host_name"]
    return out


def report(hits: list[Hit], named: dict[str, str], sources: dict[str, tuple[str, str]]) -> str:
    """For the terminal only: it names devices and addresses."""
    lines = []
    for h in hits:
        when = " to ".join(dict.fromkeys(time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) for t in (h.first, h.last)))
        who = f"{named[h.device]} ({', '.join(sorted(h.hosts))})" if h.device in named else ", ".join(sorted(h.hosts))
        lines.append(f"{who}  {h.entry}  {h.count} x {' + '.join(sorted(h.kinds))}, {when}")
        if (src := sources.get(h.entry, ("", ""))[0]):
            lines.append(f"    named in {src}")
    return "\n".join(lines)
