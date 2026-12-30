"""Read Zeek (and Suricata eve.json) logs written as JSON lines.

Two modes:
  * replay  - read finished log files once, merged in time order (used for PCAP evals)
  * follow  - tail live log files like `tail -F`, surviving rotation
"""

from __future__ import annotations

import heapq
import json
import logging
import os
import re
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

log = logging.getLogger("tapwatch")

# file name -> record type the detectors understand
LOG_TYPES = {"conn.log": "conn", "dns.log": "dns", "ssl.log": "ssl", "http.log": "http", "dhcp.log": "dhcp",
             "ftp.log": "ftp", "udm.log": "udm", "eve.json": "eve",  # udm.log: router syslog (syslogin.py)
             # The endpoint agent's osquery logs (hostrules.py): one JSON record per differential row, or
             # per snapshot. `run` follows their directories next to Zeek's (config.host_log_dirs).
             "osqueryd.results.log": "osquery", "osqueryd.snapshots.log": "osquery"}


FLEET_OSQUERY = "fleet_osquery"


def _parse_line(line: str, kind: str) -> dict | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None  # blank or Zeek TSV header; we require JSON output
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None
    rec["_type"] = kind
    if kind == "eve":
        rec["ts"] = _eve_ts(rec.get("timestamp", ""))
    elif kind == "osquery":  # when the query ran; a Sysmon row's own time is in its `utc` column
        try:
            rec["ts"] = float(rec.get("unixTime") or 0)
        except (TypeError, ValueError):
            rec["ts"] = 0.0
        name = str(rec.get("name") or "")
        if name.startswith("pack/"):
            # Fleet (#14) sends its scheduled queries in a pack, so their results are named pack/Global/<query>
            # (or pack/<team>/<query>). They come from other computers: their own type, read per agent
            # (hostrules.FleetAgents), never by the rules for the PC tapwatch runs on.
            rec["_type"], rec["name"] = FLEET_OSQUERY, name.rsplit("/", 1)[-1]
    return rec


def _eve_ts(stamp: str) -> float:
    """Suricata writes ISO timestamps like 2026-10-11T12:00:00.123456+0000."""
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return 0.0


def _read_file(path: Path, kind: str) -> Iterator[dict]:
    with path.open(errors="replace") as fh:
        for line in fh:
            rec = _parse_line(line, kind)
            if rec is not None:
                yield rec


def _dirs(log_dirs) -> list[Path]:
    return [Path(d) for d in ([log_dirs] if isinstance(log_dirs, (str, Path)) else log_dirs)]


# Zeek's hourly rotation renames conn.log to conn.2026-10-13-14-00-00.log (UTC open time). The home sensor's logs
# up to 2026-10-20 carry the close time three or four more times after it (conn.<open>.<close>.<close>.<close>.<close>.log,
# 174 of 266 conn files in the home capture): the first stamp is still the open time. Unmatched, those files were
# never replayed, summarized or pruned.
_STAMP = r"\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}"
ROTATED = re.compile(rf"^(?P<name>[a-z_]+)\.(?P<stamp>{_STAMP})(?:\.{_STAMP})*\.log$")


def rotated_ts(path: Path) -> float | None:
    """Open time (epoch) encoded in a rotated Zeek log's name, else None."""
    m = ROTATED.match(path.name)
    if not m:
        return None
    return datetime.strptime(m["stamp"], "%Y-%m-%d-%H-%M-%S").replace(tzinfo=timezone.utc).timestamp()


def log_files(d: Path, name: str) -> list[Path]:
    """Rotated files for one log, oldest first, then the live one (conn.log)."""
    stem = name.removesuffix(".log")
    rotated = sorted((p for p in d.glob(f"{stem}.*.log") if rotated_ts(p) is not None and p.name.split(".")[0] == stem),
                     key=rotated_ts)
    return rotated + ([d / name] if (d / name).exists() else [])


def opened_between(files: list[Path], since: float, until: float) -> list[Path]:
    """The files from log_files() that can hold records written between `since` and `until`: the rotated ones opened
    in that span, the last one opened before it (still open at `since`), and the live one when `until` is past the
    newest rotated file's opening (the live file was opened after it)."""
    rotated = [p for p in files if rotated_ts(p) is not None]
    live = [p for p in files if rotated_ts(p) is None]
    before = [p for p in rotated if rotated_ts(p) < since][-1:]
    inside = [p for p in rotated if since <= rotated_ts(p) < until]
    newest = rotated_ts(rotated[-1]) if rotated else float("-inf")
    return before + inside + (live if until > newest else [])


def replay(log_dirs, names: set[str] | None = None, opened: tuple[float, float] | None = None,
           skip: set[Path] | frozenset[Path] = frozenset()) -> Iterator[dict]:
    """Yield every record from every known log file (rotated ones included), oldest first. `names` keeps to those
    logs (conn.log, dns.log...); `opened` (since, until) to the files that can hold what was written then; `skip`
    leaves out files already read (replay_files)."""
    streams = []
    for files, kind in replay_files(log_dirs, names, opened):
        files = [p for p in files if p not in skip]
        if files:
            streams.append(chain.from_iterable([_read_file(p, kind) for p in files]))  # bind kind now
    yield from heapq.merge(*streams, key=lambda r: r.get("ts", 0.0))


def replay_files(log_dirs, names: set[str] | None = None,
                 opened: tuple[float, float] | None = None) -> list[tuple[list[Path], str]]:
    """The files replay() reads, per log: (files oldest first, record type)."""
    out = []
    for d in _dirs(log_dirs):
        for name, kind in LOG_TYPES.items():
            if names is not None and name not in names:
                continue
            files = log_files(d, name) if name.endswith(".log") else [d / name] if (d / name).exists() else []
            if opened is not None and name.endswith(".log"):
                files = opened_between(files, *opened)
            out.append((files, kind))
    return out


def prune(log_dirs, keep_days: float, now: float | None = None) -> list[Path]:
    """Delete rotated Zeek logs opened more than keep_days ago. Never touches live or other files."""
    cutoff = (time.time() if now is None else now) - keep_days * 86400
    gone = []
    for d in _dirs(log_dirs):
        for p in d.glob("*.log"):
            ts = rotated_ts(p)
            if ts is not None and ts < cutoff:
                try:
                    p.unlink()
                    gone.append(p)
                except OSError:
                    pass  # not ours to delete (read-only mount): leave it
    return gone


HEAD_BYTES = 1024   # how much of a file's start identifies it: past Zeek's #open stamp and osquery's calendarTime


class _Open:
    def __init__(self, fh, inode: int, offset: int):
        self.fh, self.inode, self.offset = fh, inode, offset
        self.head = b""     # the file's first bytes as read through our handle, up to HEAD_BYTES (`_head`)
        self.seen = None    # (size, mtime) by path at the last poll: unchanged means no need to look again


def _read_head(fh, n: int = HEAD_BYTES) -> bytes:
    pos = fh.tell()
    try:
        fh.seek(0)
        return fh.read(n)
    finally:
        fh.seek(pos)


def _replaced(cur: _Open, path: Path, st: os.stat_result) -> bool:
    """The path now names a different file than the one we hold open, though the mount may say otherwise.

    Neither inode numbers nor sizes identify a file on WSL's drvfs. 2026-10-17: osqueryd.results.log and the .1 it
    had just been renamed to had the same st_ino. Measured 2026-11-05 on the sensor box: after a rotation, fstat on
    the old, open handle reports the *new* file's size and inode, so the old size test (path smaller than handle)
    could never fire. The follower took the rotation for an in-place truncation, rewound the old handle to byte 0,
    re-read the old file and then waited on it forever (10-31 to 11-03, until a restart). Reading through the handle
    still gives the old file's bytes, so a file is identified by its first HEAD_BYTES: if the path's start differs
    from our handle's, the path has moved on. Zeek logs open with a `#open` stamp and osquery lines with a calendar
    time, so two different files share a start only if they hold the same first records. The inode number is only a
    hint to look, and the answer only while the file is still empty: drvfs also changes a new file's st_ino a poll
    after the rotation (measured the same day), which on its own made the follower read the new file twice.

    A read that fails says nothing about which file it is, so the error is the caller's (it tries again next poll).
    Calling it "replaced" would read the same file again from the top."""
    if len(cur.head) < HEAD_BYTES:
        cur.head = _read_head(cur.fh)   # grown since we opened it: learn more of its start
    if not cur.head:
        return st.st_ino != cur.inode   # nothing written yet: the inode is all there is
    try:
        with path.open("rb") as now:
            return now.read(len(cur.head)) != cur.head
    except FileNotFoundError:
        return True   # renamed away since the stat


class Follower:
    """Tail several log files at once, surviving Zeek's rotation.

    Each file stays open between polls. When rotation renames conn.log away, the open handle
    still points at the old file, so its last lines are read before switching to the new
    conn.log. Re-opening by path, as before, lost whatever Zeek wrote between the last poll
    and the rotation.

    A log that can't be read for a moment is tried again on the next poll while the others go on. Measured on the
    sensor box, December 2026: reading a log on the Windows drive from WSL raised "Cannot allocate memory" three
    times, and each one ended the alerter. What was read before the error is kept, and the file resumes there.
    """

    REOPEN_EVERY = 30   # failed polls in a row (about a second each) before trying a fresh handle

    def __init__(self, log_dirs, from_start: bool = False):
        self.paths = [(d / name, kind) for d in _dirs(log_dirs) for name, kind in LOG_TYPES.items()]
        self.from_start = from_start
        self._open: dict[Path, _Open] = {}
        self._started = False
        self._failures: dict[Path, int] = {}   # path -> polls in a row that couldn't read it
        self._late: set[Path] = set()          # unreadable at our first poll: their history is still history

    def poll(self) -> list[dict]:
        out: list[dict] = []
        for path, kind in self.paths:
            try:
                for rec in self._poll_file(path, kind):
                    # Which directory a record came from: two endpoint agents (Windows, WSL) log under the same query
                    # names, so the feed-silence rule tells their feeds apart by it.
                    rec["_log"] = str(path.parent)
                    out.append(rec)
            except OSError as e:
                self._failed(path, e)
            else:
                if n := self._failures.pop(path, 0):
                    log.info("reading %s again after %d failed poll(s)", path, n)
        self._started = True
        out.sort(key=lambda r: r.get("ts", 0.0))
        return out

    def _poll_file(self, path: Path, kind: str) -> Iterator[dict]:
        """One file's new records. An OSError part-way leaves its state so that the next poll carries on from there."""
        try:
            st = path.stat()
        except FileNotFoundError:
            st = None
        cur = self._open.get(path)
        seen = (st.st_size, st.st_mtime_ns) if st else None
        if cur and (st is None or ((seen != cur.seen or st.st_ino != cur.inode) and _replaced(cur, path, st))):
            yield from self._drain(cur, kind, final=True)  # rotated or deleted: finish the old file
            cur.fh.close()
            del self._open[path]
            cur = None
        if st is None:
            return
        if cur is None:
            # Files already there when we start: skip history and begin at the end.
            # Files that appear later (Zeek creates logs lazily, and after rotation): from the top.
            start = 0 if self.from_start or (self._started and path not in self._late) else st.st_size
            cur = self._open[path] = _Open(path.open("rb"), st.st_ino, start)
            self._late.discard(path)
            cur.head = _read_head(cur.fh)
        elif os.fstat(cur.fh.fileno()).st_size < cur.offset:
            # Truncated in place: the file we hold open really did shrink. Its start is the same (`_replaced` said
            # so), so this is a log rewritten from the top under the same name; drvfs's fstat can't be trusted
            # alone (see _replaced), but by now the bytes agree.
            cur.head = _read_head(cur.fh)
            cur.offset = 0
        cur.seen, cur.inode = seen, st.st_ino   # the same file, whatever number the mount gives it now
        yield from self._drain(cur, kind)

    def _failed(self, path: Path, err: OSError) -> None:
        """Say so once, keep our place, and every REOPEN_EVERY failures try a new handle in case ours went bad."""
        n = self._failures[path] = self._failures.get(path, 0) + 1
        if n == 1:
            log.warning("can't read %s (%s): trying again each second, the other logs go on", path, err)
        cur = self._open.get(path)
        if cur is None:
            if not self._started:
                self._late.add(path)
            return
        if n % self.REOPEN_EVERY:
            return
        try:
            fh = path.open("rb")
        except OSError:
            return   # the path is no better: keep the handle we have
        try:
            same = fh.read(len(cur.head)) == cur.head
        except OSError:
            fh.close()
            return
        cur.fh.close()
        if same:
            cur.fh = fh   # and the offset stands
        else:   # rotated meanwhile, and the old file can't be read: the next poll opens the new one from the top
            fh.close()
            del self._open[path]
            log.warning("gave up on the unread end of the old %s after %d failed polls", path, n)

    @staticmethod
    def _drain(cur: _Open, kind: str, final: bool = False) -> Iterator[dict]:
        cur.fh.seek(cur.offset)  # binary, so offsets are exact byte counts
        while True:
            raw = cur.fh.readline()
            if not raw or (not raw.endswith(b"\n") and not final):
                break  # partial line still being written; pick it up next poll
            cur.offset += len(raw)
            rec = _parse_line(raw.decode(errors="replace"), kind)
            if rec is not None:
                yield rec

    def close(self) -> None:
        for cur in self._open.values():
            cur.fh.close()
        self._open.clear()

    def follow(self, interval: float = 1.0, idle_ticks: bool = False) -> Iterator[dict | None]:
        """Yield records as they arrive. With idle_ticks, also yield None after each quiet poll,
        so the caller can run timers (the daily digest) on a network that's gone silent."""
        while True:
            batch = self.poll()
            yield from batch
            if not batch:
                time.sleep(interval)
                if idle_ticks:
                    yield None
