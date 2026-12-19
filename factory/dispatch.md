# The dispatch

One message per stage, sent by the operator to the planner, is the only human input of that
stage. Below are the two forms used in this run. The values that changed between stages, and
the paths of the host, are replaced by placeholders. Filling them in with this run's values
gives the four owner messages in `room.json` character for character.

The dispatch carries no design decision. It says "The band chooses the design" and then gives
the task, the place to work and how the band should work.

## Placeholders

| Placeholder | Meaning | In this run |
|---|---|---|
| `{PLANNER}` | The planner seat's full handle, typed as a mention | the planner's handle; `room.json` stores a mention as `@[[<participant id>]]` |
| `{WORKSPACE}` | The run's workspace folder | `/mnt/l/DF/ExpoD` |
| `{KIT}` | The event kit, read-only for the seats | `/opt/df/kit` |
| `{TOOLS}` | The folder that holds the two scripts of this folder, read-only for the seats | `/opt/df/ci` |
| `{BASE_SHA}` | The empty first commit of the result repository | `0fdeff29f436a589464c127da3cbc1978047ad63` |
| `{N}`, `{P}` | The stage being dispatched and the stage before it | 2 and 1, 3 and 2, 4 and 3 |
| `{PREV_SHA}` | The accepted commit of stage `{P}`, in full | see `README.md` at the root |
| `{EARLIER}` | Empty for stage 2. Otherwise the accepted commits before stage `{P}`, written as ` (stage 1 accepted at <sha>)` or ` (stage 1 accepted at <sha>, stage 2 accepted at <sha>)`, with the leading space | |
| `{FROZEN}` | `Stage 1 is frozen` for stage 2, otherwise `Stages 1 to {P} are frozen` | |
| `{FOLDERS}` | The earlier folders: `stage-1/`, then `stage-1/ and stage-2/`, then `stage-1/, stage-2/ and stage-3/` | |
| `{ARE}` | `is` for one folder, `are` for more | |

`{WORKSPACE}/inbox/roster.txt` is a plain file the operator writes before the run. It has one
line per participant: the full handle, a space, then `[owner]` or `[member]`. The seats read
it because a shell command cannot list the room's participants.

## First stage

```text
{PLANNER} Lead only Exposure stage 1 under the participant rules. Read the official task and spec now at {KIT}/challenges/exposure/spec/stage-1.md. Never open or relay later material. Verify all active participants in {WORKSPACE}/inbox/roster.txt. All three seats are enrolled. Use native room messages with literal full handles. Send EACH peer this COMPLETE assignment and current spec verbatim. Split long handoffs into numbered direct parts below 4200 characters at line boundaries where possible. Confirm completeness and both receipts. The board is optional. For board reads only the planner and reviewer have room_tasks (TaskList, TaskGet). Bash cannot access BAND. All seats use the supplied local roster for participants. Never query participants, the room or the board in a shell.
The band chooses the design. Meet the entire current spec, including requirements beyond the shipped tests. Minimize loss on unseen quarters versus the starting policy. Meet every per-request timeout in the current spec, including its longer allowances. Keep code maintainable. Planner, map requirements to evidence and flag omissions while peers work. Record decisions, reasons and findings in the room. Overlap independent work. Serialize costly checks.
Linux workspace {WORKSPACE}. Run commands explicitly there. Result repository {WORKSPACE}/result at {BASE_SHA}. Deliver precisely stage-1/ with its own source, Dockerfile and RUN.md. All services in one image, 2 vCPU, 3 GiB, offline at runtime. Normal build-time dependency downloads allowed. Include all authored product code without submodules or symlinks. Preserve supplied tests.
Only the builder edits the product. One command per shell call, no chaining. Start at this empty commit.
Use native file tools for edits. Use git -C result with rev-parse HEAD, status --short, add and commit -m on the current branch. Commit coherent increments as work progresses. Keep their history. Run rev-parse HEAD separately. Builder scratch under builder/. Smoke command forms include docker build -t df-build-... result/stage-1, docker run -d --name df-build-... -p 127.0.0.1:... df-build-..., python3 builder/<name>.py without arguments, and docker logs, stop or rm -f on your own container. Use only assigned directories and own resources. Finish smoke work before proposing full SHA and attempt to both peers.
Reviewer, derive independent cases. For each proposal clone result into a new direct child of reviews/, check out the exact SHA and verify it and earlier trees. Keep it pristine. Use review_checks with checkout = clone basename, revision = full SHA, stage = 1. check_revision runs the official isolated cumulative suites and any scope probe. Read actual reports and counts in checks/. Require all applicable cumulative checks passing, zero execution errors and the right claim. Never inspect later requirements.
Also run exercise_revision with your own Python client directly under reviews/ (client basename, optional after_restart basename). BASE_URL, httpx and Playwright are available in the isolated client. Exercise real user flows and any specified visible UI. Run checks serially. Record evidence and gaps.
The public simulator is {KIT}/challenges/exposure/test/world_1.py. Inside the exercise_revision client import world_1 and the public held helper as needed. Audit fresh independent public samples. Aim for three paired quarters versus the starting policy where feasible. Report conditions, losses, slowest request, audit errors and limits. Estimates are unofficial. Disclose missing optional measures. Reject only demonstrated violations.
Allow six minutes for receipts after complete delivery. Builds and checks can take tens of minutes each. End turns when waiting solely for peers. No sleeps or polling. Follow standing repair and delivery rules. No human approvals or steering. Send the owner the matching final verdict, full SHA, attempt, tree, evidence, elapsed time and blockers, then stop. No further stage.
```

## Later stages

```text
{PLANNER} Lead only Exposure stage {N} under the participant rules. Read the official task and spec now at {KIT}/challenges/exposure/spec/stage-{N}.md. Never open or relay later material. Verify all active participants in {WORKSPACE}/inbox/roster.txt. All three seats are enrolled. Use native room messages with literal full handles. Send EACH peer this COMPLETE assignment and current spec verbatim. Split long handoffs into numbered direct parts below 4200 characters at line boundaries where possible. Confirm completeness and both receipts. The board is optional. For board reads only the planner and reviewer have room_tasks (TaskList, TaskGet). Bash cannot access BAND. All seats use the supplied local roster for participants. Never query participants, the room or the board in a shell.
The band chooses the design. Meet the entire current spec, including requirements beyond the shipped tests. Minimize loss on unseen quarters versus the starting policy. Meet every per-request timeout in the current spec, including its longer allowances. Keep code maintainable. Planner, map requirements to evidence and flag omissions while peers work. Record decisions, reasons and findings in the room. Overlap independent work. Serialize costly checks.
Linux workspace {WORKSPACE}. Run commands explicitly there. Result repository {WORKSPACE}/result at accepted stage {P} commit {PREV_SHA}{EARLIER}. {FROZEN}: preserve {FOLDERS} byte for byte. Deliver precisely stage-{N}/ as a complete standalone copy with its own source, Dockerfile and RUN.md. All services in one image, 2 vCPU, 3 GiB, offline at runtime. Normal build-time dependency downloads allowed. Include all authored product code without submodules or symlinks. Preserve supplied tests.
Only the builder edits the product. One command per shell call, no chaining. Start from this accepted commit. First run exactly /usr/bin/python3 -I -B {TOOLS}/copy-stage-1d5ab57ac7.py {WORKSPACE} {N} to copy the committed stage-{P}/ into a new stage-{N}/, then extend only stage-{N}/.
Use native file tools for edits. Use git -C result with rev-parse HEAD, status --short, add and commit -m on the current branch. Commit coherent increments as work progresses. Keep their history. Run rev-parse HEAD separately. Builder scratch under builder/. Smoke command forms include docker build -t df-build-... result/stage-{N}, docker run -d --name df-build-... -p 127.0.0.1:... df-build-..., python3 builder/<name>.py without arguments, and docker logs, stop or rm -f on your own container. Use only assigned directories and own resources. Finish smoke work before proposing full SHA and attempt to both peers.
Reviewer, derive independent cases. For each proposal clone result into a new direct child of reviews/, check out the exact SHA and verify it and that {FOLDERS} {ARE} unchanged from {PREV_SHA}. Keep it pristine. Use review_checks with checkout = clone basename, revision = full SHA, stage = {N}. check_revision runs the official isolated cumulative suites and any scope probe. Read actual reports and counts in checks/. Require all applicable cumulative checks passing, zero execution errors and the right claim. Never inspect later requirements.
Also run exercise_revision with your own Python client directly under reviews/ (client basename, optional after_restart basename). BASE_URL, httpx and Playwright are available in the isolated client. Exercise real user flows and any specified visible UI. Run checks serially. Record evidence and gaps.
The public simulator is {KIT}/challenges/exposure/test/world_{N}.py. Inside the exercise_revision client import world_{N} and the public held helper as needed. Audit fresh independent public samples. Aim for three paired quarters versus the starting policy where feasible. Report conditions, losses, slowest request, audit errors and limits. Estimates are unofficial. Disclose missing optional measures. Reject only demonstrated violations.
Allow six minutes for receipts after complete delivery. Builds and checks can take tens of minutes each. End turns when waiting solely for peers. No sleeps or polling. Follow standing repair and delivery rules. No human approvals or steering. Send the owner the matching final verdict, full SHA, attempt, tree, evidence, elapsed time and blockers, then stop. No further stage.
```

## What each paragraph is for

1. **Handoff.** Which spec to read, who is in the room, that each peer gets the complete
   assignment and the whole current spec, and which tools can reach the room.
2. **Goal.** The task as the event states it, and that the design is the band's choice.
3. **Place and delivery.** The workspace, the commit to start from, the folder to deliver and
   the event's limits on the running service.
4. **Builder, start.** One writer, one command per shell call, and where to start. From
   stage 2 on, this is where the copy script is named.
5. **Builder, commands.** The command forms the builder's allow-list accepts. With a fixed
   allow-list a seat has to be told the exact forms, because anything else is denied.
6. **Reviewer, official checks.** A fresh clone per proposal and the `check_revision` tool.
7. **Reviewer, own client.** The `exercise_revision` tool and what the client can use.
8. **Reviewer, measurement.** The event's public simulator for the current stage.
9. **Timing and the end.** Receipts, no waiting in an open turn, no questions to the owner,
   and the final report.

## Using it for another problem

Four places name this event's task: the track and the spec path in paragraph 1, the goal
sentences about loss and timeouts in paragraph 2, the runtime limits in paragraph 3, and the
simulator in paragraph 8. Replace those with the new task. Everything else describes how this
factory works in terms of one workspace: paths, command forms and tool names.
