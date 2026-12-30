"""`tapwatch lookback`: listed hosts in the logs still on disk."""

import json

from tapwatch import lookback
from tapwatch.cli import main

T0 = 1_790_000_000.0
MAC = "00:00:5e:00:53:01"


def write(path, *recs, tail=""):
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in recs) + tail)


def rec(ts, uid, src="192.168.50.10", dst="203.0.113.5", **more):
    return {"ts": ts, "uid": uid, "id.orig_h": src, "id.orig_p": 50000, "id.resp_h": dst, "id.resp_p": 443, **more}


def logs(tmp_path):
    """A lookup of a listed host in a rotated log, the TLS session after the device changed address, and a listed address."""
    write(tmp_path / "dns.2026-09-21-14-00-00.log", rec(T0, "D1", query="cdn.Evil.example"), rec(T0, "D2", query="fine.example"),
          rec(T0, "D3", query="notevil.example"), rec(T0 - 40 * 86400, "D4", query="evil.example"))
    write(tmp_path / "ssl.log", rec(T0 + 86400, "S1", src="192.168.50.44", server_name="evil.example"))
    write(tmp_path / "conn.log", rec(T0, "D1", orig_l2_addr=MAC), rec(T0 + 86400, "S1", src="192.168.50.44", orig_l2_addr=MAC),
          rec(T0 + 90000, "C1", src="192.168.50.7", dst="198.51.100.66"), rec(T0, "C2", src="203.0.113.9", dst="198.51.100.66"),
          tail='{"ts":1790000000.0,"uid":"C3","id.orig_h":"192.168.50.7","id.resp_h":"198.51.100.66","id.re')
    write(tmp_path / "dhcp.log", {"ts": T0, "mac": MAC, "host_name": "study-laptop"})
    return tmp_path


def test_scan_follows_the_device_across_addresses_and_log_files(tmp_path):
    d = logs(tmp_path)
    hits = lookback.scan(str(d), {"198.51.100.66"}, {"evil.example"}, T0 - 86400, T0 + 2 * 86400)
    assert [(h.device, h.entry, h.count) for h in hits] == [("192.168.50.7", "198.51.100.66", 1), (MAC, "evil.example", 2)]
    laptop = hits[1]
    assert (laptop.first, laptop.last) == (T0, T0 + 86400) and laptop.kinds == {"domain lookup", "TLS connection"}
    named = lookback.names(str(d), {MAC}, T0 - 86400, T0 + 2 * 86400)
    text = lookback.report(hits, named, {"evil.example": ("https://blog.example/report", "2026-12-29")})
    assert "study-laptop (192.168.50.10, 192.168.50.44)  evil.example  2 x" in text
    assert "named in https://blog.example/report" in text
    assert lookback.scan(str(d), set(), {"evil.example"}, T0 + 2 * 86400, T0 + 3 * 86400) == []


def test_the_command_reads_the_lists_or_the_hosts_named(tmp_path, monkeypatch, capsys):
    (tmp_path / "zeek").mkdir()
    d = logs(tmp_path / "zeek")
    monkeypatch.setattr("tapwatch.cli.time.time", lambda: T0 + 2 * 86400)
    (tmp_path / "reported.tsv").write_text("198.51.100.66\treported\tmedium\tx\nevil.example\treported\tmedium\thttps://blog.example/r\n")
    (tmp_path / "mine.txt").write_text("fine.example\n")
    (tmp_path / "popular.csv").write_text("1,popular.example\n")
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"db_path: {tmp_path}/t.db\nioc_file: {tmp_path}/mine.txt\nreported_iocs_file: {tmp_path}/reported.tsv\n"
                   f"popular_domains_file: {tmp_path}/popular.csv\n")
    look = ["-c", str(cfg), "lookback", "--zeek-dir", str(d)]
    assert main(look) == 0
    out = capsys.readouterr().out
    # 198.51.100.66 is a documentation address, so the list's row is skipped as not public
    assert "evil.example" in out and "fine.example" in out and "2 match(es) for 2 domain(s) and 0 address(es)" in out
    assert not (tmp_path / "t.db").exists()                      # reads only
    assert main([*look, "evil[.]example", "198.51.100.66"]) == 0
    out = capsys.readouterr().out
    assert "2 match(es) for 1 domain(s) and 1 address(es)" in out and "fine.example" not in out
    cfg.write_text("{}\n")
    monkeypatch.chdir(tmp_path)
    assert main(look) == 1 and "update-feeds" in capsys.readouterr().err
