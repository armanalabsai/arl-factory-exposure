# The ARL factory

Four agent seats in one Band room turn one written job into shipped, checked code. The factory
does not depend on the track. The mandates in `mandates/` describe roles, hand-overs and proof,
never this problem. To point the factory at a different job, write a different dispatch message.

## The idea: nothing is done on the word of the seat that did it

ARL Protocol builds a verification layer for AI agents: paid work counts as finished only after
someone other than the worker re-runs it and signs the result. The factory applies that rule to
itself. The Builder never closes its own work. The Auditor measures it against a requirement
ledger. The Checker re-runs everything on a different machine, from a fresh clone of a pushed
revision, and records what it ran. An item closes only on the Checker's verdict.

## Seats

| Seat | Harness, model, effort | Machine | Owns |
|---|---|---|---|
| ARL Planner | Claude Code, `claude-sonnet-5-5`, high | Windows 11 office PC | The plan and its order, the time budget, every hand-over, the stage reports. Writes no product code. |
| ARL Builder | Claude Code, `claude-sonnet-5-5`, high | same PC, own working folder | The code and tests for one work item at a time. Pushes every revision it hands over. |
| ARL Auditor | Claude Code, `claude-sonnet-5-5`, high | same PC, own working folder | The requirement ledger and the evidence: probes, fuzzing against its own reference model, and the before/after score measurement on the same seeds. |
| Checker | Hermes Agent, `inferhub (frouter)` | a separate Linux machine run by a second team member | The verdict. Clean clone of the named revision, the run instructions followed as written, the shipped checks in isolated mode, the Auditor's probes, a read of the diff for weakened or skipped checks. Records revision, command, exit code and an output hash. |

### Setting it up

1. Create a Band room and add the four seats. Set each seat's instructions to its mandate file.
   The first lines of every mandate name its harness, model and effort.
2. Give each seat its own working folder. Seats share only the remote repository, never a folder.
3. The Checker runs on another machine with Git, Docker, Python and the challenge kit. The
   Checker can't trust a local folder: it clones fresh for every verdict.
4. Post one message to the Planner by `@handle`: the job, where the specs are, the repository to
   push to, and the deadline. That message is the only human input. Our dispatch named the
   challenge kit, the result repository, the four stage folders and the 20:00 Istanbul stop for
   new items. It chose no design.

## How a stage runs

1. The Planner reads that stage's spec only when the stage starts. It posts a time budget for all
   stages before the first hand-over. Our split: stage 1 1h30, stage 2 2h, stage 3 2h15, the
   rest for stage 4, weighted by each stage's share of the score.
2. Two hand-overs go out at the same moment: the first build item to the Builder, and the
   requirement ledger to the Auditor. Both work in parallel. Every hand-over carries the full
   task and the full spec text it needs, split into numbered messages if long. It never points
   at an earlier message.
3. Each item goes Builder, then Auditor, then Checker. A failed item goes back with the failing
   evidence, or as a smaller item.
4. Every stage has a score item whose only outcome is a lower loss than the plainest policy the
   spec describes. It closes on the Auditor's measurement of both policies on the same seeds,
   with the rules and time limits still kept.
5. When the Checker passes the stage, the Planner freezes the folder, posts the stage report
   (revision, checks, what was found beyond the shipped checks, what is not done), copies the
   folder to the next stage and widens the copy.

## Design choices and what they cost

| Choice | Why | Cost |
|---|---|---|
| A fourth seat, the Auditor, between Builder and Checker | The shipped checks cover a fraction of each spec. Most of the real defects in the run came from the Auditor's ledger probes and fuzzing, not the shipped checks. | About a third of the Claude Code spend, and a review hop on every item. |
| Checker on another machine and another model family | A verdict from the same machine and model as the builder repeats the builder's blind spots. A clean Linux clone also catches anything that only works in a builder's folder or only on Windows. | Hand-overs must name pushed revisions. Each verdict waits for a fresh clone and Docker build, typically 5 to 15 minutes. |
| Full spec text inside every hand-over | Seats that work from a summary miss requirements. Rehearsal showed a seat reading only the tail of a long message. | Long messages, split and numbered. |
| A score item in every stage | The Exposure score is 30% of the rubric, and a correct planner is not automatically a good one. | One item per stage spent on measurement and tuning instead of features. |
| The Planner sets its own recurring check | A Planner is woken only by messages. In rehearsal the room went silent for 50 minutes after a seat ended its turn with nothing running. | A few extra Planner turns per hour. |
| Never hold back a push | In rehearsal the Planner told the Builder to push only at stage close, which left the Checker unable to verify anything. | None. |

## Measured time and spend (the submitted run)

- **Human input:** one message, the dispatch, at 12:05 Istanbul (09:05 UTC) on 20 December 2026.
  Nothing was written in the room after it.
- **Delivery:** the first seat message was at 12:06 Istanbul, the Planner's final report at
  20:17, and the last seat message (the Planner cancelling its own recurring check) at 21:02.
- **Stages closed** on the Checker's PASS: stage 1 at 13:14, stage 2 at 14:34, stage 3 at 17:03,
  stage 4 at 20:16 (all Istanbul time).
- **Room volume:** 267 text messages, of which the Planner sent 135, the Auditor 47, the Builder
  44 and the Checker 41. The commit history has 35 commits. We made the first one (the
  mandates) before the run; each of the other 34 is named after the work item it closes.
- **Claude Code seats (`usage.json`):** `claude-sonnet-5-5`, 3 sessions, 1,593,994 output tokens,
  495,281,858 cache-read tokens and 7,378,110 cache-write tokens. At the price table in the
  challenge kit's `harness/usage.py`, this comes to USD 83.92.
- **Checker:** Hermes Agent is not read by `harness usage`. Its model id is as the provider names
  it, `inferhub (frouter)`, running on the team member's Linux machine. Its spend is not part of
  the figure above.
- **Not included:** the rehearsals we ran while building the factory (one toy stage and one
  Exposure stage 1). They are not part of the submitted room.

`harness usage` matches sessions by a path with `/` separators and found none on Windows, where
the seats wrote `\`. We produced `usage.json` with the same readers (`_claude`, `_add`) from the
three seat session logs of this run.

## How the factory catches and recovers from bad work

These cases from the submitted run are all in `room.json`.

- **Stage 1, the Checker:** `/_test/reset` crashed on a non-string `team_id`. The fix (41cba26)
  made every body refuse wrong types. The Checker then sent 431 wrong-type probes, with 0
  failures.
- **Stage 1, the Builder's own measurement:** importing a full quarter took 11.3 s against a
  10 s limit. Fixed in 4d526fa; the import now takes 1.4 s.
- **Stage 2, the Auditor:** the dashboard scrolled sideways at 375 px. Fixed in fc0d9ee.
- **Stage 3, the Checker (three FAIL verdicts):**
  - A depth cap in the move search left rule 4 unmet on dependency chains of 11 or more
    packages, and on a fan-out of 21.
  - A plan went over one second at full volume.
  - Rule 4 depended on the planner's clock.

  Each failure came back with the exact input and output. Each was fixed between 7691b13 and
  dc17e61 and re-verified from a clean clone before the stage closed.
- **Stage 4, the Auditor and the Checker:**
  - On revision 64cb11f the Checker reproduced the Auditor's failing case on its own machine:
    nine valid upgrades would close an open exposure, and the plan came back empty.
  - The root cause was the order of a step-budget test inside the search. It was fixed in
    fd0c688 and 597574a, then passed on 26 shapes x 40 seeds.
- **Seat failures:**
  - At 13:59 Istanbul the Checker's daemon dropped on its machine. Its operator restarted the
    process, and the Checker posted that it was back and resumed its open verification. No
    message was sent to the room.
  - At 16:17 all three Claude Code seats hit their usage window together. They resumed at 16:30
    on their own and continued the open items.

## What we tried that failed (rehearsals)

1. **The Planner held back pushes.** The Checker could not verify. Mandate rule added: every
   hand-over names a revision that is already pushed.
2. **A seat acted on the tail of a long message.** Hand-overs are now split into numbered
   messages, with a resend on request.
3. **Silent room.** The Auditor ended a turn with nothing running, and the Planner, which has
   no clock, never noticed. Fixed with the Planner's recurring self-check and the
   10-minute/20-minute silent-seat rule.
4. **The score was left to chance.** The first rehearsal planner kept the rules but tuned
   nothing. The score item per stage, closed on a before/after measurement, cut stage 1 loss
   by about half in the next rehearsal.

## Known limits of what we ship

- **Stage 4, forced clock:** rule 4 can leave slots unused only when the planner's clock cut is
  forced to -1 on larger planted instances, for example shape (8,6,5) seed 11. At the shipped
  clock these cases close in about 0.05 s. The Builder prepared a patch for this, but it was not
  shipped because it came after the 20:00 stop for new items.
- **Largest volume plan:** a 1000-slot plan on about 24,000 open exposures (300 deployments, 600
  advisories) took 0.94 to 1.23 s on a loaded machine, with one run over one second. Earlier
  revisions showed the same range.
- **`--mode isolated` on Windows:** it does not run on the Windows machine because of a path
  separator issue in the kit. The Checker's Linux runs cover it.
