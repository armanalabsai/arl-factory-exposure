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
- Upgrades: `POST /_test/import` takes the exports of stages 1 and 2 (`app/transfer.py`); after
  such an import `as_of` may not name a day before the highest day the document records.

Requests run one at a time under a single lock.
