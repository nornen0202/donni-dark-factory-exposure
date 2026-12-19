# Donni — Exposure, built by a three-seat dark factory

Team **Donni** · track **Exposure** · Dark Factory Hackathon 2026

Three Claude Code seats in one BAND Desktop room built all four stages of the Exposure
service. The operator posted one message per stage and nothing else. Every stage ended with an
independent PASS from the reviewer seat on the exact commit the builder proposed.

| Stage | Accepted commit | Attempts | Dispatch → final report | Official checks (isolated) |
|---|---|---|---|---|
| 1 | `6ae996cd715b93e57dcde0289ef6a5277d335bc0` | 2 (one rejection, one repair) | 46 min | 8/8 |
| 2 | `6c7f0ec2722e107dfd85fdeb1e3a07de712b5865` | 1 | 37 min | 8/8, 12/12 |
| 3 | `68728e315bd1d19fb302c420bb7c72781c68cbf7` | 1 | 3 h 05 min | 8/8, 12/12, 6/6 |
| 4 | `e4534cfee1a44635ae000e7f21099f76379f3536` | 1 | 1 h 42 min | 8/8, 12/12, 6/6, 6/6 |

The check counts are the ones the reviewer seat read from the official harness reports during
the run. Each folder was also probed against the next stage's suite and claimed only its own
stage.

## How to read this repository

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | One complete service per stage. Each has its own `Dockerfile`, `RUN.md`, source and tests. Each later folder is the previous one copied and widened. |
| `FACTORY.md` | The factory: seats, design choices, measured time and spend, how bad work is caught, what failed before this run. |
| `mandates/` | The standing instructions of the three seats, exactly as loaded in BAND Desktop during the run. |
| `factory/` | The factory's tooling: each seat's settings, the reviewer's verification service, the copy script and the dispatch template. |
| `room.json` | The unedited full download of the BAND room the run happened in. |
| `usage.json` | Token counts per model from `python -m harness usage`. |
| `LICENSE` | MIT. |

Everything under `stage-N/` was written and committed by the builder seat. The operator's
commits are the first empty commit and the ones after the stage 4 final report. Those add or
edit only the root items below the stage folders in the table and never touch `stage-N/`.

## Run a stage

Each stage folder is self-contained. For example:

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
```

`GET /health` answers `200` when the service is ready. The dashboard is at
`http://127.0.0.1:8080/dashboard`. Each folder's `RUN.md` has the details for that stage,
including restart behavior and state import.

To repeat the judges' check on a fresh clone:

```sh
python -m harness check <clone> --track exposure
python -m harness run --track exposure --repo <clone> --all --mode isolated
```

## The run in one paragraph

The room opened on 17 December 2026 at 23:20 UTC. The four dispatches went out at 23:22, 00:10,
04:12 and 07:18 UTC, and the last final report arrived at 08:59 UTC on 18 December. The operator
waited 3 h 24 min before sending stage 3 so that the subscription's usage window would reset;
no message was sent to the room during that wait. In stage 1 the reviewer rejected the first
proposal because the state import accepted a document with an extra field and one with a forged
token. The builder reproduced both, fixed the cause and passed on the next attempt. Stages 2, 3
and 4 passed on the first proposal. `FACTORY.md` has the details.
