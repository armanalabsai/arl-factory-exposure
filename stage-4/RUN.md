# Exposure, stage 3

Python 3.12 and its standard library only; storage is SQLite inside the container
(`/data/exposure.db`, written with `synchronous=FULL` before every answer).

Build and start (from this folder):

    docker build -t exposure-stage-3 .
    docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3

`GET /health` answers 200 as soon as the log has been replayed. State is kept in `/data` of the
container, so it survives `docker restart` and `docker kill` of the same container.

Own tests (no dependencies; Python 3.12), from this folder:

    python -m unittest discover -s tests -t .

What stage 3 adds, and where it lives:

- `requires` on releases and `via` on exposures: `app/rules.py` (`parse_requires`),
  `app/graph.py` (top-level packages), `app/state.py` (`State.release`, `exposure_row`).
- Reading the past (`as_of`): `State` keeps every scan, every change of criticality and windows
  and every exposure with the days it was open, so a past day is read, not replayed
  (`open_then`, `Deployment.scan_at`, `Deployment.settings_at`).
- Plans: `app/planner.py` moves packages together when a requirement would break (rule 3) and
  goes on until no set of upgrades of one deployment could still close an exposure (rule 4).
  The packages a move forces are found by following the requirements (no depth cap); only a
  real choice between ways is searched, 200 choices at most per upgrade. Limit: a request must
  be answered in a second, so after 0.3 s the plan stops ordering upgrades by value and only
  completes, and after 0.6 s it stops. Measured here: 300 deployments x 30 packages with every
  release requiring five neighbours, 9000 exposures, 1000 slots: all 7500 closable exposures
  are closed in 0.4 s. With 32,000 open exposures and requirements on ten packages (the dense
  case) building the candidate upgrades alone takes 0.4-0.6 s, so the stop at 0.6 s ends the
  plan early: a slot may stay unused although a closing set exists, and every upgrade in the
  plan still satisfies rule 3.
- Upgrades: `POST /_test/import` takes the exports of stages 1 and 2 (`app/transfer.py`); after
  such an import `as_of` may not name a day before the highest day the document records.

Requests run one at a time under a single lock.
