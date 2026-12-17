# Exposure, stage 1: build and run

Everything runs in one image: a single Python process (standard library only, no
dependencies to download) that serves the HTTP API and keeps its state in a journal file.

## Build and start

From this folder (`stage-1/`):

```sh
docker build -t exposure-stage-1 .
docker run -d --name exposure-stage-1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-1
```

The service answers `GET /health` with `200` as soon as it is ready, normally in well under a
second. It needs no network at run time and no manual setup. It is meant for 2 vCPU and 3 GiB
and uses a small fraction of either.

## State and restarts

Every accepted request is appended to `/data/journal.log` inside the container and flushed to
disk (`fsync`) before the response is sent. After a restart, including a kill that gives the
process no chance to shut down, the service replays the journal and answers exactly as before:
state, highest accepted day, tokens, plans and the stored responses of idempotent retries. The
file lives in the container's own filesystem, which a container restart keeps. To restart:

```sh
docker restart exposure-stage-1
```

`POST /_test/reset` replaces the journal with the reset. `GET /_test/export` returns the
journal as one JSON document, sealed with a digest, and `POST /_test/import` restores the
service from one. An import first checks the document's fields, its digest and a full replay
into a fresh state, so a document the service did not produce (an unknown field, an edited,
dropped, added or reordered entry) is `422` and changes nothing.

## Choices worth knowing

* **Plans.** `exposure/planner.py` chooses each day's upgrades. For each deployment and
  package with open exposures it picks the released version that leaves the least weight
  behind (counting exposures that version would open); it values a candidate by the weight it
  removes over the next twelve days (the fix-by step, known exploits, and an advisory's
  likelihood as the chance it will be exploited); the best candidates fill the slots. It
  never leaves a slot unused while an allowed upgrade could still close an exposure, and
  slots nothing could close bring packages up to the newest release where that opens no
  exposure.
* **Retries.** The idempotency record is kept per caller (not per token) with the first
  response, including refusals, and survives restarts.
* **Layout.** `exposure/endpoints.py` (routes, validation, decisions), `state.py` (the world and
  the events that change it), `service.py` (request order, retries, state transfer),
  `journal.py` (durable log), `planner.py`, `server.py`. Run the unit tests with
  `python -m unittest discover -s tests` from this folder.
