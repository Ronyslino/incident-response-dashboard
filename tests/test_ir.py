import time
from ir import core


def fresh():
    con = core.db(":memory:"); return con


def test_seed_metrics():
    con = fresh(); now = time.time(); core.seed(con, now)
    m = core.metrics(con, now)
    assert m["total"] == 4 and m["open"] == 3 and m["critical_open"] == 1
    assert m["mtta"] == 40          # (6 + 20 + 95) / 3 minutes
    assert m["breaches"] == 1       # the data leak was acknowledged after 95 min (SLA for high: 60 min)
    assert m["mttc"] == 3.5         # ransomware contained after 1 h, phishing after 6 h


def test_playbook_attached_and_phases():
    con = fresh(); iid = core.create(con, "t", "phishing", "high", "me")
    assert con.execute("select count(*) from task where incident=?", (iid,)).fetchone()[0] == 6
    for _ in range(10):
        core.advance(con, iid)
    inc = con.execute("select * from incident where id=?", (iid,)).fetchone()
    assert inc["phase"] == "Closed" and inc["acked"] and inc["contained"] and inc["closed"]


def test_report_contains_timeline():
    con = fresh(); iid = core.create(con, "Test", "ransomware", "critical", "me", "summary")
    core.log(con, iid, "me", "host isolated")
    md = core.report_md(con, iid)
    assert "# Incident report IR-0001: Test" in md and "host isolated" in md and "- [ ] Isolate" in md
