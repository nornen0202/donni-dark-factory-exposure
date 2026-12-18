# Exposure, stage 3: build and run

Everything runs in one image: a single Python process (standard library only, no
dependencies to download) that serves the HTTP API and the dashboard page, and keeps its state
in a journal file.

## Build and start

From this folder (`stage-3/`):

```sh
docker build -t exposure-stage-3 .
docker run -d --name exposure-stage-3 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-3
```

The service answers `GET /health` with `200` as soon as it is ready, normally in well under a
second (a long journal takes a little longer to replay). It needs no network at run time and
no manual setup. It is meant for 2 vCPU and 3 GiB and uses a small fraction of either.

The dashboard is at `http://127.0.0.1:8080/dashboard`: it needs no token to load; type the
ops token and press Open.

## State and restarts

Every accepted request is appended to `/data/journal.log` inside the container and flushed to
disk (`fsync`) before the response is sent. After a restart, including a kill that gives the
process no chance to shut down, the service replays the journal and answers exactly as before:
state, highest accepted day, tokens, plans, yanks, freezes, the past that `as_of` reads and
the stored responses of idempotent retries. The file lives in the container's own filesystem,
which a container restart keeps. To restart:

```sh
docker restart exposure-stage-3
```

`POST /_test/reset` replaces the journal with the reset. `GET /_test/export` returns the
journal as one JSON document (`format` `exposure-journal/3`), sealed with a digest, and
`POST /_test/import` restores the service from one. An import first checks the document's
fields, its digest and a full replay into a fresh state, so a document the service did not
produce (an unknown field, an edited, dropped, added or reordered entry) is `422` and changes
nothing. It also restores a document exported by the stage-1 or the stage-2 service
(`exposure-journal/1`, `/2`): the quarter continues and the responses completed before the
export are repeated exactly as they were sent. Such a document has no past before its last
day, so an `as_of` before that day is `422`; the import records that day in the journal.

## What stage 3 adds

* **Requirements.** A release may carry `requires`; `exposure/state.py` keeps them with the
  release. `via` of an exposure is worked out from what the deployment runs: `State.tops_of`
  (for the present and, from the scans kept, for any past day).
* **Reading the past.** `as_of` on `GET /exposures`, `/summary` and `/deployments/{id}`.
  The state keeps, besides the present, every exposure with the days it was open and, for each
  deployment, every scan and every setting by day. A request is never accepted for a day
  before the highest accepted one, so a past day is final: its open exposures and summary are
  worked out once and kept.
* **Plans that keep requirements holding** (rule 3) and **fill slots as rule 4 demands**:
  see below.

## Choices worth knowing

* **Plans.** `exposure/planner.py` chooses each day's upgrades. A deployment's choice is a
  *bundle*: a set of upgrades that rule 3 allows, found from an upgrade that closes an exposure
  by mending what it breaks (moving the required package into its range, or the requiring one
  to a newer release; every set rule 3 allows holds one such set, so none is missed). A bundle
  is worth the weight it removes over the next twelve days (the fix-by step, known exploits and
  an advisory's likelihood as the chance it will be exploited) less the weight it opens.
  Upgrades of a `wren`, `heron` or `crane` package to one version share a slot, so bundles of
  many deployments are taken by the set of slots that adds the most per slot across the
  fleet; every plain upgrade takes a slot of its own. A deployment may take several bundles
  (of different packages) and joins, at no cost, the slots others have taken for whatever else
  pays. Slots that remain go, as rule 4 demands,
  to the best set that could still close an exposure; before the plan is answered no such set
  is left (a set found for a smaller number of slots than was first tried is looked for again).
  Choosing tries the newest upgrades of each kind of version; the search that rule 4 needs
  tries all of them.
* **Retries.** The idempotency record is kept per caller (not per token) with the first
  response, including refusals, and survives restarts.
* **Memory.** The world is a large heap of long-lived objects without cycles, so the server sets
  it aside (`gc.freeze`) and collects far less often, which keeps a request from stalling.
* **Layout.** `exposure/endpoints.py` (routes, validation, decisions), `state.py` (the world,
  its past and the events that change it), `versions.py`, `service.py` (request order,
  retries, state transfer), `journal.py` (durable log), `planner.py`, `dashboard.py`,
  `server.py`. Run the unit tests with `python -m unittest discover -s tests` from this folder.
