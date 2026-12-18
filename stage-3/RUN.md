# Exposure, stage 2: build and run

Everything runs in one image: a single Python process (standard library only, no
dependencies to download) that serves the HTTP API and the dashboard page, and keeps its state
in a journal file.

## Build and start

From this folder (`stage-2/`):

```sh
docker build -t exposure-stage-2 .
docker run -d --name exposure-stage-2 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-2
```

The service answers `GET /health` with `200` as soon as it is ready, normally in well under a
second. It needs no network at run time and no manual setup. It is meant for 2 vCPU and 3 GiB
and uses a small fraction of either.

The dashboard is at `http://127.0.0.1:8080/dashboard`: it needs no token to load; type the
ops token and press Open.

## State and restarts

Every accepted request is appended to `/data/journal.log` inside the container and flushed to
disk (`fsync`) before the response is sent. After a restart, including a kill that gives the
process no chance to shut down, the service replays the journal and answers exactly as before:
state, highest accepted day, tokens, plans, yanks, freezes and the stored responses of
idempotent retries. The file lives in the container's own filesystem, which a container
restart keeps. To restart:

```sh
docker restart exposure-stage-2
```

`POST /_test/reset` replaces the journal with the reset. `GET /_test/export` returns the
journal as one JSON document (`format` `exposure-journal/2`), sealed with a digest, and
`POST /_test/import` restores the service from one. An import first checks the document's
fields, its digest and a full replay into a fresh state, so a document the service did not
produce (an unknown field, an edited, dropped, added or reordered entry) is `422` and changes
nothing. It also restores a document exported by the stage-1 service (`exposure-journal/1`),
whose packages are all in the `plain` ecosystem: the quarter continues and the responses
completed before the export are repeated exactly as stage 1 sent them.

## What stage 2 adds

* **Ecosystems.** `plain`, `wren`, `heron`, `crane`; a package is an ecosystem and a name.
  `exposure/versions.py` holds the grammar and order of each ecosystem's versions; a version
  is kept as written and compared through its sort key, so `2.0` and `2.0.0` (heron) are the
  same version. A missing `ecosystem` is `plain`, any other value is `422`.
* **Yanks and freezes.** `POST /yanks` (feed token) and `POST /freezes` (team token for its
  own deployments, or ops) are events like any other: idempotent, journaled, replayed. A
  yanked version is never planned; a frozen deployment gets no upgrade on its frozen days.
* **Dashboard.** `exposure/dashboard.py` is one self-contained page (inline script and style,
  no request to another host). It reads `/summary` and `/exposures?limit=50` with the token
  typed in; with a token that is not the ops token it shows an error and no fleet.

## Choices worth knowing

* **Plans.** `exposure/planner.py` chooses each day's upgrades. For each deployment and
  package with open exposures it considers the released, not-yanked versions that close an
  exposure and values each by the weight it removes over the next twelve days (the fix-by
  step, known exploits, and an advisory's likelihood as the chance it will be exploited) less
  the weight it opens. Upgrades of a `wren`, `heron` or `crane` package to one version share a
  slot, so the planner picks (package, version) groups, then joins the other deployments that
  can take the same version for free; every plain upgrade takes a slot of its own. It never
  leaves a slot unused while an allowed upgrade could still close an exposure, and slots
  nothing could close bring packages up to the newest release where that opens no exposure.
* **Retries.** The idempotency record is kept per caller (not per token) with the first
  response, including refusals, and survives restarts.
* **Layout.** `exposure/endpoints.py` (routes, validation, decisions), `state.py` (the world and
  the events that change it), `versions.py`, `service.py` (request order, retries, state
  transfer), `journal.py` (durable log), `planner.py`, `dashboard.py`, `server.py`. Run the unit
  tests with `python -m unittest discover -s tests` from this folder.
