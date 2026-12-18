# Exposure, stage 4: build and run

Everything runs in one image: a single Python process (standard library only, no
dependencies to download) that serves the HTTP API and the dashboard page, and keeps its state
in a journal file.

## Build and start

From this folder (`stage-4/`):

```sh
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
```

The service answers `GET /health` with `200` as soon as it is ready, normally in well under a
second (a long journal takes a little longer to replay). It needs no network at run time and
no manual setup. It is meant for 2 vCPU and 3 GiB and uses a small fraction of either.

The dashboard is at `http://127.0.0.1:8080/dashboard`: it needs no token to load; type the
ops token and press Open. It is unchanged from stage 2.

## State and restarts

Every accepted request is appended to `/data/journal.log` inside the container and flushed to
disk (`fsync`) before the response is sent. After a restart, including a kill that gives the
process no chance to shut down, the service replays the journal and answers exactly as before:
state, highest accepted day, tokens, plans, yanks, freezes, amendments, withdrawals,
acceptances, the past that `as_of` reads, what `known` reads show and the stored responses of
idempotent retries. The file lives in the container's own filesystem, which a container restart
keeps. To restart:

```sh
docker restart exposure-stage-4
```

`POST /_test/reset` replaces the journal with the reset. `GET /_test/export` returns the
journal as one JSON document (`format` `exposure-journal/4`), sealed with a digest, and
`POST /_test/import` restores the service from one. An import first checks the document's
fields, its digest and a full replay into a fresh state, so a document the service did not
produce (an unknown field, an edited, dropped, added or reordered entry) is `422` and changes
nothing.

It also restores a document exported by an earlier stage's service (`exposure-journal/1`,
`/2`, `/3`): the quarter continues and the responses completed before the export are repeated
exactly as they were sent. No advisory in such a document was amended or withdrawn and it has
no acceptances. The import records the document's highest day in the journal as a *cutoff*:
afterwards a scan dated before it is `409 stale_time` (the scans of an earlier stage are never
late), and `known` must be at least that day (the document says nothing of what was known
earlier, so it is `422` below it). A stage-1 or stage-2 document has no past before its last day
either, so there an `as_of` before that day is `422` too (a *floor*, recorded the same way); a
stage-3 document keeps its past.

## What stage 4 adds

* **Revisions.** `exposure/model.py`: an `Advisory` keeps every revision (ranges and severity,
  with the moment, i.e. day and acceptance order, it was made), and its withdrawal. A
  `Deployment` keeps every scan with its moment. `POST /advisories/{id}/amendments` and
  `/withdrawal`, and `/exploited` with `since`, are in `endpoints.py`; all three answer
  `409 withdrawn` for a withdrawn advisory.
* **Exposures over time.** `exposure/history.py`: a `Tracker` follows one deployment moment by
  moment (what its scans reported, what each advisory covered then) and records when each
  exposure started and stopped holding. A scan or an advisory revision re-settles only the
  advisories of the packages that changed. A scan dated before the highest accepted day (up to 14
  days) is put among the deployment's scans by its moment and the deployment's tracker is rebuilt
  by `replay`, so the days it covers are rewritten. `last_scan_day` is the highest day among a
  deployment's scans.
* **Reading what was known.** `exposure/reading.py`: a `Reading` is one view (`as_of`, and
  `known`). The state remembers the order in which the highest accepted day rose
  (`State.raised`), so *the first accepted request with a day above `known`* is one sequence
  number; a view as known at `known` uses only what had been accepted before it. Deployments
  with a late scan accepted after that point are rebuilt without it (`State.known_timeline`,
  kept in a bounded cache); all others are read as they are.
* **Accepted risk.** `POST /acceptances`; every exposure record carries `accepted_until`; an
  accepted exposure is never overdue and weighs nothing, but still counts in `open_exposures`
  and `exploited_open`.
* **Fix-by** is the exposure's `opened_day` plus the days for the advisory's severity on the
  day that is read (rule 5), so an amended severity moves the due day.
* **Plans** (`exposure/planner.py`) are stage 3's plus rule 4's acceptance: an exposure
  accepted on the plan's day is not counted as open for rule 4, and the days it stays accepted
  are left out of the weight a bundle removes. Plans therefore ignore exposures a team has
  accepted and spend the slots on the others.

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
  pays. Slots that remain go, as rule 4 demands, to the best set that could still close an
  exposure; before the plan is answered no such set is left. Choosing tries the newest
  upgrades of each kind of version; the search that rule 4 needs tries all of them.
* **Upgrades that fail.** The service does not guess: a plan is a plan, and the scanner's next
  report of what a deployment really runs is what counts. A deployment whose upgrade did not
  happen still has its exposure and is planned again.
* **Retries.** The idempotency record is kept per caller (not per token) with the first
  response, including refusals, and survives restarts.
* **Memory.** The world is a large heap of long-lived objects without cycles, so the server sets
  it aside (`gc.freeze`) and collects far less often, which keeps a request from stalling.
* **Layout.** `exposure/endpoints.py` (routes, validation, decisions), `state.py` (the world
  and the events that change it), `model.py` (advisories, scans, deployments, exposures),
  `history.py` (moment-by-moment exposure tracking), `reading.py` (views of the present, the
  past and what was known), `versions.py`, `service.py` (request order, retries, state
  transfer), `journal.py` (durable log), `planner.py`, `dashboard.py`, `server.py`. Run the
  unit tests with `python -m unittest discover -s tests` from this folder.
