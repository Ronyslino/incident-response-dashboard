"""Run: python app.py  ->  http://127.0.0.1:5000   (a sample database is created on first start)"""
import os
import time
from flask import Flask, render_template, request, redirect, Response, abort
from ir import core

app = Flask(__name__)
con = core.db(os.environ.get("IR_DB"))
if not con.execute("select count(*) from incident").fetchone()[0]:
    core.seed(con)
app.jinja_env.filters["t"] = lambda ts: time.strftime("%d %b %H:%M", time.localtime(ts)) if ts else "—"
app.jinja_env.filters["dur"] = lambda m: "—" if m is None else (f"{int(m)} min" if abs(m) < 120 else f"{m / 60:.1f} h")


@app.route("/")
def index():
    rows = con.execute("select * from incident order by closed is not null, created desc").fetchall()
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows = sorted(rows, key=lambda r: (r["phase"] == "Closed", sev[r["severity"]]))
    return render_template("index.html", rows=rows, m=core.metrics(con), sla=core.sla_state, phases=core.PHASES)


@app.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        f = request.form
        iid = core.create(con, f["title"], f["category"], f["severity"], f["owner"] or "analyst", f.get("summary", ""))
        return redirect(f"/incident/{iid}")
    return render_template("new.html", cats=core.PLAYBOOKS)


@app.route("/incident/<int:iid>")
def incident(iid):
    inc = con.execute("select * from incident where id=?", (iid,)).fetchone() or abort(404)
    ev = con.execute("select * from event where incident=? order by ts desc", (iid,)).fetchall()
    tasks = con.execute("select * from task where incident=? order by pos", (iid,)).fetchall()
    return render_template("incident.html", inc=inc, ev=ev, tasks=tasks, s=core.sla_state(inc), phases=core.PHASES)


@app.post("/incident/<int:iid>/<action>")
def act(iid, action):
    if action == "ack":
        core.ack(con, iid)
    elif action == "advance":
        core.advance(con, iid)
    elif action == "note" and request.form.get("text"):
        core.log(con, iid, request.form.get("author") or "analyst", request.form["text"])
    elif action == "task":
        core.toggle(con, int(request.form["task"]))
    return redirect(f"/incident/{iid}")


@app.route("/incident/<int:iid>/report.md")
def report(iid):
    return Response(core.report_md(con, iid), mimetype="text/markdown")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
