# Factory tooling

These are the files the factory ran with, besides the three mandates. None of it is product
code and no stage folder uses it. The two scripts and the settings were written before the
submitted run in the operator's preparation checkout, with AI coding assistance, and were not
changed during the run. `dispatch.md` is the template the four dispatch messages follow,
written up after the run from the messages in `room.json`. `FACTORY.md` at the root explains
the design; this folder is what you need to stand it up.

| File | What it is |
|---|---|
| `checks-2968174ad4.py` | The reviewer's verification service: a local MCP server over standard input and output, with three tools. Byte-identical to the file that ran. |
| `copy-stage-1d5ab57ac7.py` | Copies the last committed stage folder into a new folder for the next stage. Byte-identical to the file that ran. The builder ran it once at the start of stages 2, 3 and 4. |
| `settings/planner.json`, `settings/builder.json`, `settings/reviewer.json` | Each seat's Claude Code `settings.json` from the run: allow-list, deny-list, permission mode, memory and hosted connectors off. Host paths are replaced by placeholders. |
| `dispatch.md` | The message the operator sends for a stage, as a template, with a note on each paragraph. |

The ten hexadecimal digits in each script's name are the start of its SHA-256
(`sha256sum factory/*.py`). `room.json` shows the builder calling the copy script by that
name, so the name in the room identifies the content here.

## Placeholders

| Placeholder | Meaning | In this run |
|---|---|---|
| `{WORKSPACE}` | The run's workspace folder | `/mnt/l/DF/ExpoD` |
| `{KIT}` | The event kit, not writable by the seats' user | `/opt/df/kit` |
| `{TOOLS}` | Where the two scripts are installed, not writable by the seats' user | `/opt/df/ci` |
| `{PYTHON}` | The Python in which `python -m harness` works | a virtual environment with the kit's `harness/requirements.txt` |
| `{SEAT_HOMES}`, `{TOKEN_FILE}`, `{DOCKER_HOME_CONFIG}`, `{DOCKER_CLIENT_CONFIG}`, `{DOCKER_ENGINE_FILES}`, `{OPERATOR_RECORDS}`, `{OLD_WORKSPACES}` | Deny-list entries for the operator's own locations: the other seats' home folders, the model token, Docker's client configuration and engine files, the operator's records and older workspaces | not published |

A permission rule writes an absolute path with one extra leading slash. A placeholder already
holds its own leading slash, so `Edit(/{WORKSPACE}/result/**)` becomes
`Edit(//mnt/l/DF/ExpoD/result/**)`. Putting the run's values back into the three settings
files reproduces the files the seats ran with, byte for byte.

## Standing it up

1. **Workspace.** Create `{WORKSPACE}` with `result/`, `builder/`, `reviews/`, `checks/` and
   `inbox/`. `result/` is a new Git repository holding one empty commit, with the name and
   e-mail the builder seat commits under set in its configuration. `inbox/roster.txt` lists
   the room's participants (format in `dispatch.md`).
2. **Kit and tools.** Put the event kit at `{KIT}` and the two scripts at `{TOOLS}`, owned by
   another user so the seats can read but not change them. Make sure
   `{PYTHON} -m harness run --mode isolated` works once on any repository, which also builds
   the harness's own runner image.
3. **Seats.** Give each seat its own Claude Code configuration folder and put the matching
   file from `settings/` there as `settings.json`, with the placeholders filled in. The entries
   `mcp__jam` and `mcp__room_tasks__…` are the room messaging and task board tools that BAND
   Desktop attaches to a seat.
4. **Reviewer's service.** Register the server for the reviewer seat only. Run this as that
   seat, with `CLAUDE_CONFIG_DIR` set to its configuration folder, so that it does not land
   in your own configuration:

   ```sh
   claude mcp add-json --scope user review_checks '{
     "type": "stdio",
     "command": "{PYTHON}",
     "args": ["-I", "-B", "{TOOLS}/checks-2968174ad4.py",
              "--root", "{WORKSPACE}", "--kit", "{KIT}",
              "--manifest", "<SHA-256 of {KIT}/kickoff-manifest.json>",
              "--track", "exposure"]
   }'
   ```

   The server clears its environment when it starts. It keeps `DOCKER_CONFIG` and drops
   `DOCKER_HOST`, so Docker has to be reachable through the default socket or through the
   current context of that configuration folder. `docker` and `git` have to be in `/usr/bin`
   or `/bin`.

   The run added three things that depend on the host. `--prebuilt-client sha256:…` named a
   client image built earlier, to save the build on each call; without it the server builds
   that image itself. `DOCKER_CONFIG` pointed at a rootless Docker install. The command was
   wrapped in `bwrap` to mount the Docker command line plugins at their usual path.
5. **Dispatch.** Fill in `dispatch.md` for the stage and send it to the planner once.

After the run, the operator stood the server up again from the file in this folder, in a new
workspace and without the `bwrap` wrapper or the prebuilt image, and called all three tools on
the stage 4 folder. All three worked.

## What the reviewer's service does

The server starts only on Linux, as a user other than root, with `python -I` and a kit folder
its user cannot write. On each verification call it compares `kickoff-manifest.json` with the
SHA-256 given at start, and every kit file with that manifest, before and after the work. A
changed test or simulator stops the review instead of passing it.

- `engine_info` returns the container server's version.
- `check_revision` takes a full commit ID, a stage number and the name of a clean clone
  directly under `reviews/`. It refuses unless the clone and `result/` are both at that
  commit, the clone has no untracked or ignored files, and the stage folders are exactly 1 to
  the stage. Then it runs `python -m harness run --stage <stage> --mode isolated` on the
  clone and returns the exit status and the location of the log and report.
- `exercise_revision` takes the same three values and the name of a Python file the reviewer
  wrote under `reviews/`, and optionally a second file. It builds the stage folder, starts
  the service on an internal Docker network, and runs the first file in a separate container.
  That container reaches only the service, mounts no host folder, has a read-only file system
  apart from a temporary `/tmp`, and runs without capabilities. If the first file exits with
  zero and a second file was named, the server restarts the same service and runs the second
  one. The client gets `BASE_URL`, httpx and Playwright.

Each verification call writes `execution.json`, logs and reports to a new `checks/run-<id>/`
folder. The server returns no verdict. The reviewer reads the evidence and decides.

**The part written for this event** is `client_modules`. For the `exposure` track it adds the
kit's public simulator modules for the stages up to the current one, their shared `held`
helper and the modules of the kit's `harness` package to what the reviewer's client can
import. That is how the reviewer measured loss against the starting policy. Later stages'
simulators, specs and tests are never included. For the `toy` track it adds nothing.

For another track of this kit, change that function, the `--track` choices in `main()` and
the stage range of 1 to 4 in `verify_input` and `FIELDS`. The rest relies on the kit's
`harness` package and its `kickoff-manifest.json`, so a problem outside this kit needs its own
way to run the official checks.

## What the copy script does

`python3 -I -B {TOOLS}/copy-stage-1d5ab57ac7.py {WORKSPACE} <stage>` writes the files of the
previous stage folder, as committed at `HEAD`, into a new `stage-<stage>/`. It refuses if it
is not run from the workspace folder, the target exists, the checkout is not clean or the
earlier folders are not exactly the expected ones, and it verifies each blob's hash. It stages
and commits nothing, and prints the source commit so the builder can compare it with the
handoff. The builder's allow-list names the script only in the three exact commands for
stages 2, 3 and 4.
