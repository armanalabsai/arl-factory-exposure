# Exposure, stage 1

Python 3.12 and its standard library only; storage is SQLite inside the container
(`/data/exposure.db`, written with `synchronous=FULL` before every answer).

Build and start (from this folder):

    docker build -t exposure-stage-1 .
    docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1

`GET /health` answers 200 as soon as the log has been replayed (well under a second for a
quarter's worth of data). State is kept in `/data` of the container, so it survives
`docker restart` and `docker kill` of the same container.

Own tests (no dependencies; Python 3.12), from this folder:

    python -m unittest discover -s tests -t .
