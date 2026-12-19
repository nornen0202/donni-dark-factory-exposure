# The factory

Three seats, one writer, one independent verdict per proposal. The operator sends the official
job for a stage once and then only watches. This file describes the factory as it ran for this
submission, what it cost, how it catches bad work, and what failed on the way here.

## Seats

| Seat (as the room shows it) | Mandate | Harness · model · effort | Owns | Must not |
|---|---|---|---|---|
| DF Practice Planner | [mandates/df-practice-planner.md](mandates/df-practice-planner.md) | Claude Code · `claude-sonnet-5-5` · high | Reads the current spec, hands the complete task to both peers, tracks each proposal by stage, full SHA and attempt, freezes accepted work, writes the final report | Edit the product or issue a verdict |
| DF Claude Standby | [mandates/df-claude-standby.md](mandates/df-claude-standby.md) | Claude Code · `claude-sonnet-5-5` · high | Every product edit and commit, build and smoke checks, the proposal | Judge its own work |
| DF R2 Reviewer | [mandates/df-r2-reviewer.md](mandates/df-r2-reviewer.md) | Claude Code · `claude-opus-5-5` · high | A verdict on one exact commit, from a fresh clone, using the official checks plus its own cases | Edit the candidate or the supplied checks |

The mandates are generic. They name no endpoint, field or error code, and the same three files
ran the practice track and this one.

## How a stage flows

1. **Dispatch.** The operator posts one message to the planner: the path of the current spec,
   the workspace, the base commit, the delivery rules and the constraints.
2. **Handoff.** The planner sends each peer the complete assignment and the whole current spec
   in numbered parts, and waits for a receipt from both. A summary or a file path alone does not
   count as a handoff.
3. **Build.** The builder copies the previous accepted folder, widens the copy, commits as it
   goes, builds the image, runs the service and exercises it. Meanwhile the reviewer writes its
   own test client from the spec, before it has seen the builder's results.
4. **Proposal.** The builder sends the stage, attempt number and full commit SHA to both peers.
   The planner acknowledges it and forwards the same identity to the reviewer.
5. **Verdict.** The reviewer clones the repository into a new folder, checks out that SHA and
   confirms the earlier stage folders are byte-identical. It runs the official isolated suites
   for every stage up to the current one, a probe of the next stage's suite, its own client and
   a real container restart. Then it sends PASS, REJECT or BLOCKED with the evidence.
6. **Repair or freeze.** A REJECT with a reproduction lets the builder repair, up to three
   times. A PASS on the matching SHA lets the planner freeze the folder and report to the owner.
   A failed third repair or a missing prerequisite ends the stage as BLOCKED. Nobody asks the
   human for a decision.

## Design choices and why

- **One writer.** Two seats editing the same tree can ship conflicting fixes. With one writer
  the Git history is a single line that maps to the room.
- **Verdict from a fresh clone.** The reviewer never sees the builder's working directory, so a
  file the builder forgot to commit fails the review, as it would for a judge.
- **Stronger model on review, cheaper model on volume.** The builder and planner produce most of
  the tokens and run on Sonnet. The reviewer makes the accept or reject decision and runs on
  Opus. The earlier lineup used a different model family for review, which is a better guard
  against shared blind spots; see "What failed before this run" for why it changed.
- **The planner forwards every proposal.** A builder message that fails to reach the reviewer
  otherwise stalls the room with no error. The planner's forward makes delivery redundant.
- **Identity on every message.** Proposals, verdicts and receipts all carry stage, full SHA and
  attempt, so a late or repeated message cannot be matched to the wrong commit.
- **Seats end their turn while waiting.** No seat sleeps or polls. A waiting seat that holds its
  turn open cannot receive the message it is waiting for.
- **No approvals during the run.** Each seat runs with a fixed allow-list. A command outside the
  list is denied at once instead of becoming a question to the owner.
- **Three repairs, then stop.** A cap keeps a stage from looping. Two was too few in an earlier
  run; three leaves room for one misread and one real fix.

## Standing it up

You need BAND Desktop, Claude Code, Git, Docker and the event kit. The files the steps below
refer to are in [`factory/`](factory/README.md): each seat's settings, the reviewer's
verification service, the copy script and the dispatch template.

1. **Create three agents in BAND Desktop** with the display names above and paste each mandate
   file as the agent's instructions. Use the "owned Claude Code" runtime with the model and
   effort from the first lines of each mandate.
2. **Give each seat its own home directory and settings.** Each seat ran with a separate Claude
   Code configuration folder, auto-memory off, hosted connectors off and permission mode
   `dontAsk`. The allow-lists were:
   - *Planner:* read-only Git on the result repository, read access to the kit, the room
     messaging tools and read-only task board tools.
   - *Builder:* file edits under the result repository and its scratch folder, `git add` and
     `git commit` on the result repository, `docker build`, `run`, `logs`, `stop` and `rm` for
     containers with its own name prefix, `curl` to localhost, its own Python scripts and the
     room messaging tools.
   - *Reviewer:* `git clone` into its review folder, file edits there, its own Python scripts,
     read-only Git on the result repository, the room messaging tools and the two verification
     tools below.

   The lists above are a summary. The exact files are in
   [`factory/settings/`](factory/settings/).
3. **Give the reviewer a verification service.** A small local tool server,
   [`factory/checks-2968174ad4.py`](factory/checks-2968174ad4.py), exposes two verification
   calls.
   `check_revision` runs the official harness in isolated mode on a named clean checkout and
   revision, for every stage up to the current one plus the next-stage probe, and writes the
   reports to a folder the reviewer can read. `exercise_revision` builds the candidate, starts
   it on an internal network and runs the reviewer's own client against it, including a
   container restart. The reviewer cannot pass arbitrary commands to Docker.
4. **Create an empty result repository** with one empty commit, outside any preparation
   material, and a workspace with `result/`, `builder/`, `reviews/`, `checks/` and `inbox/`.
   `inbox/` holds a plain list of the room's participants. Install
   [`factory/copy-stage-1d5ab57ac7.py`](factory/copy-stage-1d5ab57ac7.py) where the builder
   can run it but not change it.
5. **Start with empty memory.** New room, new seat sessions, no saved notes.
6. **Dispatch each stage once** to the planner and do not write in the room again until its
   final report. The message is [`factory/dispatch.md`](factory/dispatch.md) with the stage's
   values filled in. Check that the result HEAD equals the accepted SHA and that earlier
   folders are unchanged before sending the next stage.

**Operator side.** The dispatch messages, the checks between stages, the room download, the
measurements after the run and the writing of this file, `README.md` and `factory/README.md`
were done with an operator-side Claude Code session
(`claude-opus-5-5`, later `claude-fable-5-2`) working for the team's one human member. That
session was never a participant in the room. Its only path to the seats was the four dispatch
messages, and it is not counted in `usage.json` because it was not a seat.

The run used Windows 11 with a dedicated WSL2 Ubuntu distribution, rootless Docker 29.10.1,
BAND Desktop 0.6.3 and Claude Code 2.1.347. The seats saw only Linux paths.

## What the run cost

**Time.** Measured from the room log, dispatch to the planner's final report.

| Stage | Dispatch (UTC) | Final report (UTC) | Elapsed | Attempts |
|---|---|---|---|---|
| 1 | 17 Dec 23:22:15 | 18 Dec 00:08:04 | 45 min 49 s | 2 |
| 2 | 18 Dec 00:10:33 | 18 Dec 00:47:47 | 37 min 14 s | 1 |
| 3 | 18 Dec 04:12:17 | 18 Dec 07:17:02 | 3 h 04 min 45 s | 1 |
| 4 | 18 Dec 07:18:13 | 18 Dec 08:59:48 | 1 h 41 min 35 s | 1 |

Working time was 6 h 09 min. The room spans 9 h 38 min from the first to the last seat message,
because the operator held stage 3 for 3 h 24 min until the subscription's five-hour usage
window reset. Nothing was sent to the room during the hold.

**Model spend.** From `usage.json`, three sessions, one per seat.

| Model | Seats | Input | Cache write | Cache read | Output | At list price |
|---|---|---|---|---|---|---|
| `claude-sonnet-5-5` | planner, builder | 1,328 | 2,285,617 | 101,962,382 | 677,985 | $22.69 |
| `claude-opus-5-5` | reviewer | 494 | 1,387,098 | 34,048,178 | 242,508 | $18.60 |

The total is **$41.29** at the price table in the event harness. The seats ran on a Claude
subscription, so no metered bill exists; the figure is what the same tokens would cost through
the API.

**Share of the work.** The room holds 2,627 events: builder 1,606, reviewer 627, planner 390,
owner 4. The owner's four events are the four dispatches.

## How the factory catches a bad result

**The rejection in this run (stage 1).** The builder's first proposal, `e953f8e5`, passed all
eight shipped checks. The reviewer's own client, written from the spec, sent the state import a
document with an extra field and one with a forged token. Both were accepted with `204`, and
the forged token then authenticated. The reviewer sent REJECT with both reproductions at
23:57 UTC, 4 min 30 s after receiving the proposal. The builder reproduced them on the rejected
commit, made the import verify exact fields, a digest over the entries and a full replay before
changing anything, and proposed `6ae996cd` three minutes later. The reviewer reran its cases and
the official suites from a new clone: 303 of 303 of its own checks and 12 of 12 restart checks
passed, and it sent PASS at 00:07 UTC.

**What the reviewer ran on each accepted commit.**

| Stage | Official suites | Reviewer's own client | Restart checks | Loss vs. starting policy (public samples, unofficial) |
|---|---|---|---|---|
| 1 | 8/8 | 303/303 | 12/12 | 47% to 55% lower |
| 2 | 8/8, 12/12 | 722/722 | 12/12 | 55% to 70% lower |
| 3 | 8/8, 12/12, 6/6 | 819/819 | 18/18 | 61% to 85% lower |
| 4 | 8/8, 12/12, 6/6, 6/6 | 974/974 | 27/27 | 68% to 73% lower |

The loss figures come from the public simulator and the reviewer's own implementation of the
starting policy. They are estimates, not the judges' score.

**Other guards.**

- The reviewer treats a missing report, an interrupted run or an empty count as a blocker, not
  as a pass.
- Each folder is probed against the next stage's suite, so a folder that solves a later stage
  is noticed before it is accepted.
- The planner accepts a PASS only when stage, SHA and attempt match the proposal both peers
  received.
- After every stage the operator verified, outside the room, that HEAD equals the accepted SHA,
  the tree is clean, earlier stage trees never changed in any intermediate commit, and no
  container was left running. These checks sent nothing to the room.

**Gaps the reviewer recorded.** These are in the final reports in `room.json`. The main ones:
the export digest key is in the source, so someone who read it could seal a forged export; the
reviewer's starting-policy baseline searches sets of at most four upgrades; one of four planned
public quarters in stage 4 was skipped for time; and export and import were not timed at the
largest size by the reviewer.

## Measured after the run

After the last final report the operator measured the four accepted folders again. This
happened outside the room, on a fresh clone, and changed nothing in the stage folders. Each service ran in a container limited to 2 CPUs and 3 GiB and was
driven by the kit's public simulator with seeds chosen after the run.

| Stage | Quarters | Loss removed vs. starting policy (lowest / mean / highest, unofficial) | Slowest response |
|---|---|---|---|
| 1 | 4 | 51% / 54% / 57% | 0.11 s |
| 2 | 4 | 55% / 65% / 75% | 0.22 s |
| 3 | 7 | 67% / 80% / 87% | 0.83 s |
| 4 | 9 | 60% / 75% / 84% | 0.19 s |

- **Coverage.** 24 quarters: 90 days, plus one of 180 days per stage, and for stages 3 and 4
  every profile the simulator offers.
- **No failed quarter.** The simulator reported no broken rule, no late answer and no
  misreport in any of the 24. No container restarted or ran out of memory. Memory in use
  after each stage's quarters was 50 to 137 MiB.
- **The 0.83 s response.** It came from one stage 3 quarter measured while the host was under
  other load: that quarter took 618 s of wall time, against 47 s when repeated. Every other
  quarter stayed at or below 0.33 s, and the same quarter repeated twice on the idle machine
  peaked at 0.25 s and 0.22 s. The limit is one second, so the margin depends on what else
  the host is doing.
- **Largest sizes.** Six more quarters, at least one per stage, set the simulator's sizes to
  the spec's upper bounds for deployments, teams, packages, advisories and days (300, 20, 100,
  600 and 180). In the four quarters of stages 3 and 4 the simulator's bundle waves add a few
  packages and advisories on top, so those ran slightly above the spec's data volume. The
  slowest response was 0.30 s and memory in use afterwards was at most 230 MiB.

The loss figures use the reviewer seat's implementation of the starting policy, as in the
table above. They are not the judges' score, which is capped by the organizers' own planner
and scaled by checks this team cannot see.

## What failed before this run

These runs happened while the factory was being developed. None of their code or rooms is in
this repository. Each failure changed the factory, not the product.

- **A dispatch that misstated a limit.** One earlier run ended BLOCKED at stage 1 because the
  operator's dispatch said every request had a one-second limit, while the spec allows longer
  for some calls. The builder could not satisfy both. The dispatch now says to meet every
  timeout in the current spec, including its longer allowances.
- **A self-imposed cutoff.** A later run passed stages 1 and 2 and ended BLOCKED at stage 3.
  All official checks passed, but the reviewer reproduced missed results caused by a time
  cutoff the builder had set for itself. Two changes followed: the builder mandate now says
  never to let a self-imposed limit drop a required result and to check both result and
  response time at the largest inputs the spec allows, and the repair cap went from two to
  three.
- **A silent stall.** In a practice room the builder addressed the reviewer by copying the
  bracketed identifier that received messages display. BAND did not deliver it, and the room
  sat idle. The mandates now require literal handles typed as plain text, and the planner
  forwards every proposal to the reviewer.
- **Denied reads.** With `dontAsk`, a seat cannot read outside its working directory unless
  allowed. The first practice run ended BLOCKED because the planner could not open the spec.
  The kit path is now on every seat's allow-list.
- **The lineup.** Until 17 December the planner and reviewer ran on Codex with OpenAI models
  and only the builder ran on Claude Code. That account's weekly allowance ran out during
  development, so all three seats moved to Claude Code. The practice track then passed two
  stages unattended with the new lineup before this run started.

## What was reused

- **Event kit.** The organizers' harness, the Exposure specs and the public simulator, used
  unchanged.
- **Product code.** None. Every file under `stage-1/` to `stage-4/` was written by the builder
  seat in the submitted room. The services use the Python standard library only, on the
  `python:3.12-slim` base image.
- **Factory assets made before the run.** The three mandates, the per-seat allow-lists, the
  reviewer's verification service and the script that copies the last accepted folder forward.
  They were developed on the practice track and in the earlier runs described above, and were
  not changed during the submitted run. All but the mandates are in `factory/`.
- **Tools.** BAND Desktop with its owned Claude Code runtime, Claude Code, Git and rootless
  Docker.

## Limits

- All three seats now share one model family. The reviewer is a different model from the
  builder, but a reviewer from another provider would be a stronger check.
- One subscription feeds three seats. A long stage can approach the five-hour usage window, and
  the operator has to time the dispatch around it.
- The planner's handoff repeats the whole spec to both peers. That is deliberate, and it is a
  large share of the cached input tokens.
- The factory has only run stages one at a time. The guide allows giving the planner the whole
  sequence up front; that was not tried.
