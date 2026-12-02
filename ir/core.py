"""SQLite storage, SLA logic and metrics."""
from __future__ import annotations
import sqlite3
import time
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
PHASES = ["Detection & Analysis", "Containment", "Eradication", "Recovery", "Post-incident review", "Closed"]
SLA = {  # minutes: (acknowledge, contain)
    "critical": (15, 240), "high": (60, 480), "medium": (240, 1440), "low": (1440, 4320)}
PLAYBOOKS = yaml.safe_load((Path(__file__).with_name("playbooks.yaml")).read_text())

SCHEMA = """
create table if not exists incident(id integer primary key, title text, category text, severity text, phase text,
  owner text, created real, acked real, contained real, closed real, summary text);
create table if not exists event(id integer primary key, incident integer, ts real, author text, text text);
create table if not exists task(id integer primary key, incident integer, pos integer, text text, done integer default 0);
"""


def db(path=None):
    con = sqlite3.connect(path or ROOT / "ir.db", check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def create(con, title, category, severity, owner, summary="", created=None):
    now = created or time.time()
    cur = con.execute("insert into incident(title,category,severity,phase,owner,created,summary) values(?,?,?,?,?,?,?)",
                      (title, category, severity, PHASES[0], owner, now, summary))
    iid = cur.lastrowid
    for i, t in enumerate(PLAYBOOKS.get(category, [])):
        con.execute("insert into task(incident,pos,text) values(?,?,?)", (iid, i, t))
    log(con, iid, "system", f"Incident opened · severity {severity} · playbook '{category}'", now)
    con.commit()
    return iid


def log(con, iid, author, text, ts=None):
    con.execute("insert into event(incident,ts,author,text) values(?,?,?,?)", (iid, ts or time.time(), author, text))
    con.commit()


def advance(con, iid, author="analyst", ts=None):
    inc = con.execute("select * from incident where id=?", (iid,)).fetchone()
    i = PHASES.index(inc["phase"])
    if i >= len(PHASES) - 1:
        return inc["phase"]
    nxt, now = PHASES[i + 1], ts or time.time()
    sets = {"phase": nxt}
    if not inc["acked"]:
        sets["acked"] = now
    if nxt == "Eradication" and not inc["contained"]:
        sets["contained"] = now
    if nxt == "Closed":
        sets["closed"] = now
    con.execute("update incident set " + ",".join(f"{k}=?" for k in sets) + " where id=?", (*sets.values(), iid))
    log(con, iid, author, f"Phase → {nxt}", now)
    return nxt


def ack(con, iid, author="analyst", ts=None):
    now = ts or time.time()
    con.execute("update incident set acked=coalesce(acked, ?) where id=?", (now, iid))
    log(con, iid, author, "Incident acknowledged", now)


def toggle(con, tid):
    con.execute("update task set done = 1 - done where id=?", (tid,))
    con.commit()


def sla_state(inc, now=None):
    now = now or time.time()
    a_min, c_min = SLA[inc["severity"]]
    ack_left = None if inc["acked"] else (inc["created"] + a_min * 60 - now) / 60
    cont_left = None if inc["contained"] else (inc["created"] + c_min * 60 - now) / 60
    breached = (inc["acked"] or now) - inc["created"] > a_min * 60 or ((inc["contained"] or now) - inc["created"] > c_min * 60 and inc["phase"] != "Closed")
    return dict(ack_left=ack_left, contain_left=cont_left, breached=breached, ack_sla=a_min, contain_sla=c_min)


def metrics(con, now=None):
    rows = con.execute("select * from incident").fetchall()
    acked = [r["acked"] - r["created"] for r in rows if r["acked"]]
    contained = [r["contained"] - r["created"] for r in rows if r["contained"]]
    open_ = [r for r in rows if r["phase"] != "Closed"]
    return dict(total=len(rows), open=len(open_), critical_open=sum(r["severity"] == "critical" for r in open_),
                mtta=round(sum(acked) / len(acked) / 60) if acked else None,
                mttc=round(sum(contained) / len(contained) / 3600, 1) if contained else None,
                breaches=sum(sla_state(r, now)["breached"] for r in rows))


def report_md(con, iid) -> str:
    inc = con.execute("select * from incident where id=?", (iid,)).fetchone()
    ev = con.execute("select * from event where incident=? order by ts", (iid,)).fetchall()
    tasks = con.execute("select * from task where incident=? order by pos", (iid,)).fetchall()
    f = lambda t: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "—"
    out = [f"# Incident report IR-{inc['id']:04d}: {inc['title']}", "",
           f"- **Severity:** {inc['severity']}  ", f"- **Category:** {inc['category']}  ", f"- **Owner:** {inc['owner']}  ",
           f"- **Phase:** {inc['phase']}  ", f"- **Opened:** {f(inc['created'])} · **Acknowledged:** {f(inc['acked'])} · "
           f"**Contained:** {f(inc['contained'])} · **Closed:** {f(inc['closed'])}", "", "## Summary", inc["summary"] or "—", "",
           "## Playbook", *[f"- [{'x' if t['done'] else ' '}] {t['text']}" for t in tasks], "", "## Timeline",
           *[f"- {f(e['ts'])} — **{e['author']}**: {e['text']}" for e in ev]]
    return "\n".join(out) + "\n"


def seed(con, now=None):
    """Sample incidents relative to `now` so the SLA timers are meaningful."""
    now = now or time.time()
    h = 3600
    a = create(con, "Ransomware on finance workstation WS-FIN-02", "ransomware", "critical", "Ronys", "EDR alerted on mass file renames (.locked) and shadow-copy deletion.", now - 5 * h)
    ack(con, a, "Ronys", now - 5 * h + 6 * 60); advance(con, a, "Ronys", now - 5 * h + 7 * 60)
    log(con, a, "Ronys", "Host isolated from the network via EDR", now - 5 * h + 9 * 60)
    advance(con, a, "Ronys", now - 4 * h)
    for t in con.execute("select id from task where incident=? and pos<4", (a,)).fetchall():
        toggle(con, t["id"])
    b = create(con, "Credential phishing campaign 'Invoice overdue'", "phishing", "high", "Giulia", "17 users received the message, 2 clicked, 1 entered credentials.", now - 26 * h)
    ack(con, b, "Giulia", now - 26 * h + 20 * 60)
    for p in range(5):
        advance(con, b, "Giulia", now - 26 * h + (1 + p) * 3 * h)
    for t in con.execute("select id from task where incident=?", (b,)).fetchall():
        toggle(con, t["id"])
    c = create(con, "Impossible-travel sign-in for m.rossi", "account-compromise", "medium", "Marco", "Sign-in from Lagos 40 min after a sign-in from Bergamo.", now - 2 * h)
    d = create(con, "Public link to HR folder found", "data-leak", "high", "Ronys", "A shared link to /HR/2026 was accessible without login.", now - 3 * h)
    ack(con, d, "Ronys", now - 3 * h + 95 * 60)
    con.commit()
