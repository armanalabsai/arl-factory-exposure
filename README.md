# ARL factory: Exposure track

Entry of **Team ARL Protocol** to the Dark Factory hackathon, **Exposure** track.

A band of four agent seats built all four stages from one dispatched task. Nobody touched the
room, the code or a decision after that message.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | How the factory works: seats, design choices and what they cost, measured time and spend, what failed in rehearsal, and how bad work is caught. Start here. |
| `mandates/` | One mandate per seat, named after the seat as the room shows it. Each mandate starts with its harness, model and effort. |
| `room.json` | The room of the submitted run, downloaded whole from Band and left unchanged. |
| `usage.json` | Tokens per model for the seats that run on Claude Code, written with `python -m harness usage` rules. |
| `stage-1/` … `stage-4/` | One complete service per stage. Each has its own `Dockerfile`, `RUN.md`, source and tests. `stage-N/` is `stage-(N-1)/` carried forward and widened to that stage's spec. |

## Result in one paragraph

All four folders claim their stage on the shipped checks (`harness run --stage N` for N = 1..4,
highest contiguous stage 4). The Checker on a separate Linux machine passed every stage from a
clean clone in isolated mode. Against the starting policy each stage describes, the planner's
quarter loss is 0.28 to 0.61 of the starting policy's loss at stages 1 and 2, 0.15 to 0.48 at
stage 3, and about 0.40 overall at stage 4 (0.29 to 0.56 per quarter), with every rule kept and
every request under one second in the measured worlds. The known limits are listed at the end of
`FACTORY.md`.

## Run a stage

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Every stage folder's `RUN.md` gives the same steps for that stage and how to run its own tests.

## Contact

Team ARL Protocol, team@arlcoin.io, https://arlcoin.io
