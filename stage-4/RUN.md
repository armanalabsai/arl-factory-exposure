# Exposure, stage 4

Python 3.12 and its standard library only; storage is SQLite inside the container
(`/data/exposure.db`, written with `synchronous=FULL` before every answer).

Build and start (from this folder):

    docker build -t exposure-stage-4 .
    docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4

`GET /health` answers 200 as soon as the log has been replayed. State is kept in `/data` of the
container, so it survives `docker restart` and `docker kill` of the same container.

Own tests (no dependencies; Python 3.12), from this folder:

    python -m unittest discover -s tests -t .

Stages 1 to 3 are in `../stage-1` to `../stage-3` and are not changed; this folder is the stage
3 service with the changes below (`tests/test_stage4.py` covers each of them).

What stage 4 adds, and where it lives:

- Amendments, withdrawals and `since` on exploit flags: `app/routes.py` (`check_amendment`,
  `refine_amendment`, `run_withdrawal`, `check_flag`), `State.amend`, `State.withdraw`,
  `State.flag`. An advisory keeps every revision (`Revision`: ranges and severity from a moment
  on), `amended_day` and `withdrawn_day`. A body is checked in the order of the spec: ids,
  body (an amendment's ranges are read in the advisory's ecosystem, `Route.refine`), key,
  stale time, then the state (`withdrawn`, `already_exploited`, `before_publication`).
- Exposures by moment: a moment is `(day, number of the request)`. `State.history` works out
  every exposure of a deployment from its scans and the revisions of the advisories of the
  packages it ran (`exposures_to`), so a late scan or amendment gives the same answer as if it
  had come in order. The requests that arrive in order of day (all but late scans) only open
  and close exposures at the current moment (`open`, `close`); a late scan works out the
  exposures of its deployment again (`State.refresh`). `fix_by` is not stored: it is the
  opened day plus the days for the severity on the day read (`Advisory.severity_at`).
- Late scans: `Route.late` (14 for scans, 0 for the rest) in `service.apply`, which also keeps
  the floor of an upgrade. Scans are kept sorted by day and acceptance (`Deployment.scans`);
  `last_scan_day` is the highest day.
- Reading what was known: `known` on `GET /exposures` and `GET /summary` (`State.view`).
  `State.marks` remembers which request first raised the highest day over each earlier day, so
  `known` names a number of requests (`cutoff_of`) and every view (`history`, `scan_at`,
  `severity_at`, `exploited_on`, `accepted_until`) counts only requests before it.
- Accepted risk: `POST /acceptances` (`State.accept`); `accepted_until` on every exposure, no
  `overdue`, weight 0 and not counted by rule 4 on a day an acceptance covers
  (`State.count`, `planner.build_units`).
- Upgrades: `POST /_test/import` takes the exports of stages 1 to 3 (`app/transfer.py`; format
  `exposure-service/4` is exported); after such an import a scan or a `known` before the
  highest day the document records is refused (`State.floor`).
- Failed upgrades need nothing from the service: a deployment runs what its scans report.

Stage 3 parts (requirements, `via`, `as_of`, plans that move packages together) work as before.
A request must be answered in a second. The plan is made in three steps: upgrades in order of
the weight they avoid (cut by the clock after 0.3 s), then every upgrade whose other moves the
requirements force, with no clock, then every upgrade that takes a choice between ways, searched
within a fixed count of branches (`COMPLETE_CALLS`), so it ends the same way on every machine.
A slot is left unused only when no set of upgrades of one deployment that rule 3 allows closes
an exposure, as far as that search reaches; the clock only affects the order and the extra moves
tried in the first step, and a limit of 0.8 s guards the request. Every upgrade in the plan
satisfies rule 3.

Limits: the first `known` read after a change works out the exposures of each deployment again
from its scans (and keeps them for later reads of the same `known`); on a very large fleet that
first read takes longer than the next ones.

Requests run one at a time under a single lock.
