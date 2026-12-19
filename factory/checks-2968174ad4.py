"""Local, stdio-only review tools for an isolated service and a fixed test suite.

The operator fixes the checkout root, event kit, manifest and track before launch.
Clients can supply a full revision, a clean review clone name and a test file name.
There is no shell, generic Docker API, arbitrary output path or verdict here.
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid
import zipfile


NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,72}")
REVISION = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MAX_CLIENT = 256 * 1024
# Whole disposable processes, including Docker startup. Never override the
# harness's health checks, a simulator's per-request timeout or suite limits.
CLIENT_SECONDS = 600
SIMULATION_SECONDS = 1800


class Refused(ValueError):
    """An error message suitable for the room."""


def checked_child(parent, name, *, file=False):
    if not isinstance(name, str) or not NAME.fullmatch(name) or name.endswith("."):
        raise Refused("Use a single plain name.")
    path = parent / name
    if path.resolve() != path or path.is_symlink() or not (path.is_file() if file else path.is_dir()):
        raise Refused("Expected an ordinary file or directory in the assigned workspace.")
    return path


def clean_environment():
    # No session keys, model credentials, Git overrides, shell init or Python path.
    return {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin",
            "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
            **{k: os.environ[k] for k in ("DOCKER_CONFIG", "WSL_INTEROP", "WSL_DISTRO_NAME")
               if k in os.environ}}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
        check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=150,
    ).stdout


def verify_input(root, revision, stage, checkout):
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise Refused("A full lowercase commit ID is required.")
    if type(stage) is not int or not 1 <= stage <= 4:
        raise Refused("Invalid stage.")
    result = checked_child(root, "result")
    clone = checked_child(checked_child(root, "reviews"), checkout)
    for repo in (result, clone):
        if not (repo / ".git").is_dir() or (repo / ".git").resolve() != repo / ".git":
            raise Refused("Expected a standalone checkout.")
        if git(repo, "rev-parse", "--verify", "HEAD^{commit}").strip() != revision.encode():
            raise Refused("The proposal and review HEAD must match the requested commit.")
    if os.path.samefile(result / ".git", clone / ".git"):
        raise Refused("Use an independent review clone.")
    if git(clone, "status", "--porcelain", "--ignored", "-uall", "-z"):
        raise Refused("The review checkout is not clean.")
    if any(entry.split(b" ", 1)[0] not in (b"100644", b"100755")
           for entry in git(clone, "ls-tree", "-r", "-z", revision).split(b"\0") if entry):
        raise Refused("Only normal tracked files are supported.")
    actual = {p.name for p in clone.iterdir() if p.name.startswith("stage-")}
    if actual != {f"stage-{index}" for index in range(1, stage + 1)}:
        raise Refused("The request must use the current contiguous stage.")
    folder = checked_child(clone, f"stage-{stage}")
    checked_child(folder, "Dockerfile", file=True)
    for p in folder.rglob("*"):
        if p.name.lower() == ".git" or p.is_symlink() or not (p.is_dir() or p.is_file()):
            raise Refused("Unexpected entry in build context.")
    return clone


def client_source(root, filename):
    path = checked_child(checked_child(root, "reviews"), filename, file=True)
    if path.suffix != ".py":
        raise Refused("Expected a Python client file under reviews.")
    with path.open("rb") as f:
        meta = os.fstat(f.fileno())
        if meta.st_nlink != 1 or not stat.S_ISREG(meta.st_mode):
            raise Refused("Expected an ordinary client file without other links.")
        code = f.read(MAX_CLIENT + 1)
    if not code.strip() or len(code) > MAX_CLIENT or b"\0" in code:
        raise Refused("Client file is empty, binary or too large.")
    return code


def verify_kit(kit, digest):
    manifest = (kit / "kickoff-manifest.json").read_bytes()
    if hashlib.sha256(manifest).hexdigest() != digest:
        raise Refused("Manifest changed.")
    files = json.loads(manifest)
    if "harness/cli.py" not in files or "harness/Dockerfile" not in files:
        raise Refused("Incomplete manifest.")
    for name, expected in files.items():
        item = kit / name
        if (not item.resolve().is_relative_to(kit) or item.resolve() != item or
                hashlib.sha256(item.read_bytes()).hexdigest() != expected):
            raise Refused("Kit integrity check failed.")
    return len(files)


def docker(*args, timeout=120, **kwargs):
    return subprocess.run(["docker", *args], timeout=timeout, **kwargs)


def engine_info():
    p = docker("version", "--format", "{{.Server.Version}}", capture_output=True,
               stdin=subprocess.DEVNULL, check=True)
    value = p.stdout.decode("ascii").strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][\w.-]+)?", value):
        raise Refused("Unrecognised container server version.")
    return {"server": value}


def suite_args(track, stage, checkout, out):
    return [sys.executable, "-B", "-m", "harness", "run", "--track", track,
            "--repo", str(checkout), "--stage", str(stage), "--mode", "isolated", "--out", str(out)]


def run_suite(kit, track, stage, checkout, folder):
    out = folder / "suite"
    cmd = suite_args(track, stage, checkout, out)
    with (folder / "suite.log").open("xb") as log:
        proc = subprocess.run(cmd, cwd=kit, stdin=subprocess.DEVNULL,
                              stdout=log, stderr=subprocess.STDOUT, timeout=21600)
    return {"command": cmd, "exit": proc.returncode, "report": str(out / "report.json"),
            "report_written": (out / "report.json").is_file()}


# The official runner installs Chromium in root's cache. Give the independent
# client a readable browser without changing the runner, the suite or its user.
CLIENT_DOCKERFILE = b"""FROM df-harness-runner:latest AS base
FROM base
COPY --from=base --chown=1000:1000 /root/.cache/ms-playwright/ /opt/df-browsers/
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/df-browsers
USER 1000:1000
"""


def client_image(runner):
    if runner != "df-harness-runner":
        raise Refused("Unexpected official image. Check the kit version.")
    result = docker("build", "--quiet", "--network=none", "--pull=false", "-",
                    input=CLIENT_DOCKERFILE, check=True, capture_output=True, timeout=1800)
    image = result.stdout.decode("ascii").strip()
    if not IMAGE_ID.fullmatch(image):
        raise Refused("Independent client image ID unavailable.")
    return image


def reusable_client(pinned):
    """Check the operator's exact prebuilt browser image against the current runner."""
    if pinned is None:
        return False
    if not isinstance(pinned, str) or not IMAGE_ID.fullmatch(pinned):
        raise Refused("Expected the immutable ID of the prepared client.")
    fmt = "[{{json .Id}},{{json .RootFS.Layers}},{{json .Config}},{{json .Architecture}},{{json .Os}}]"
    try:
        result = docker("image", "inspect", "--format", fmt, "df-harness-runner:latest", pinned,
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        if result.returncode:
            return False
        base, client = [json.loads(line) for line in result.stdout.splitlines()]
        base_id, layers, config, arch, system = base
        image, copied, derived, client_arch, client_system = client
        if (image != pinned or not IMAGE_ID.fullmatch(base_id) or base_id == image
                or not arch or arch != client_arch or system != "linux" or client_system != system
                or not isinstance(layers, list) or not layers or not isinstance(copied, list)
                or len(copied) != len(layers) + 1 or copied[:-1] != layers
                or not all(IMAGE_ID.fullmatch(layer) for layer in copied)
                or not isinstance(config, dict) or not isinstance(derived, dict)
                or not isinstance(config.get("Env"), list)):
            return False
        expected = {**config, "User": "1000:1000",
                    "Env": config["Env"] + ["PLAYWRIGHT_BROWSERS_PATH=/opt/df-browsers"]}
        return derived == expected
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, RecursionError):
        return False


# A client may import the organizer's public simulator without granting either
# container access to the kit, the host, a later stage, or a second service.
ZIP_CLIENT = """import runpy, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as folder:
    app = Path(folder) / "review.zip"
    app.write_bytes(sys.stdin.buffer.read())
    runpy.run_path(str(app), run_name="__main__")
"""


def client_modules(kit, digest, track, stage):
    if track == "toy":
        return {}
    if track != "exposure" or type(stage) is not int or not 1 <= stage <= 4:
        raise Refused("Unknown client scope.")
    raw = (kit / "kickoff-manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise Refused("Manifest changed.")
    manifest = json.loads(raw)
    folder = "challenges/exposure/test/"
    names = ["held.py", *(f"world_{i}.py" for i in range(1, stage + 1))]
    selected = {name: folder + name for name in names}
    # Include only importable modules in the common harness package. No tests,
    # fixtures, specifications, unlisted files or user-specified module names.
    selected.update({p: p for p in manifest if re.fullmatch(r"harness/[a-zA-Z0-9_]+\.py", p)})
    modules = {}
    for name, relative in sorted(selected.items()):
        path = kit / relative
        if relative not in manifest or path.resolve() != path or not path.is_file():
            raise Refused("Missing or redirected client module.")
        source = path.read_bytes()
        if hashlib.sha256(source).hexdigest() != manifest[relative]:
            raise Refused("Client module changed.")
        modules[name] = source
    return modules


def client_payload(program, modules):
    if not modules:
        return program
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        # Fixed ZIP metadata makes the exact input stream reproducible.
        for name, content in [("__main__.py", program), *sorted(modules.items())]:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100444 << 16
            archive.writestr(entry, content)
    return stream.getvalue()


def client_args(network, base_url, runner, name, *, bundled=False):
    return ["run", "--rm", "-i", "--name", name, "--network", network, "--pull=never",
            "--init", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "1536m", "--cpus", "1", "--pids-limit", "256", "--shm-size", "256m",
            "--user", "1000:1000", "--tmpfs", "/tmp:rw,nosuid,nodev,size=384m",
            "-e", "HOME=/tmp", "-e", f"BASE_URL={base_url}", runner, "python", "-I", "-B",
            *(["-c", ZIP_CLIENT] if bundled else ["-"])]


@contextlib.contextmanager
def review_resources():
    """Run all cleanups without hiding an earlier service or client error."""
    with contextlib.ExitStack() as stack:
        try:
            yield stack
        except Exception as primary:
            try:
                stack.close()
            except Exception as cleanup:
                primary.cleanup_error = type(cleanup).__name__
            raise


def cleanup_failed_start(driver, service, image, network):
    """Docker may have started the service before the CLI timed out."""
    try:
        info = docker("container", "inspect", "--format",
                      "{{.Id}} {{.Name}} {{.Config.Image}} {{.HostConfig.NetworkMode}}", service,
                      stdin=subprocess.DEVNULL, capture_output=True)
        if info.returncode:
            return
        fields = info.stdout.decode("ascii").split()
        if (len(fields) == 4 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
                and fields[1:] == ["/" + service, image, network]):
            # Use the immutable ID. A replacement with the same name must survive.
            driver.stop(fields[0])
    except (OSError, subprocess.SubprocessError, UnicodeError, driver.DockerError):
        # A failed inspection grants no authority to remove anything by name.
        return


def run_client(stage, checkout, folder, code, after, modules, prebuilt=None):
    """Execute the reviewer's file only inside the disposable, isolated client."""
    from harness import cli, docker_driver as dd

    phase_limit = SIMULATION_SECONDS if modules else CLIENT_SECONDS
    token = uuid.uuid4().hex
    network = "df-review-" + token
    service = "df-service-" + token
    image = "df-review/" + token
    results = []
    with review_resources() as stack:
        # Only the client environment may be reused. Always build and run the proposal.
        reused = reusable_client(prebuilt)
        client = prebuilt if reused else client_image(cli.ensure_runner_image())
        dd.build_image(checkout / f"stage-{stage}", image)
        stack.callback(dd.remove_image, image)
        dd.ensure_internal_network(network)
        stack.callback(docker, "network", "rm", network, check=True,
                       stdin=subprocess.DEVNULL, capture_output=True)
        if docker("network", "inspect", "-f", "{{.Internal}}", network, check=True,
                  stdin=subprocess.DEVNULL, capture_output=True).stdout.strip() != b"true":
            raise Refused("Isolated network unavailable.")
        try:
            dd.start_service(image, mode=dd.ISOLATED, name=service, network=network)
        except dd.DockerError:
            cleanup_failed_start(dd, service, image, network)
            raise
        stack.callback(dd.stop, service)
        url = f"http://{service}:{dd.CONTAINER_PORT}"
        for phase, program in (("client", code), ("after-restart", after)):
            if program is None:
                continue
            if phase == "after-restart":
                docker("restart", service, stdin=subprocess.DEVNULL, capture_output=True, check=True)
            cli.wait_healthy_inside(url, network, service)
            name = f"df-{phase}-{token}"
            args = client_args(network, url, client, name, bundled=bool(modules))
            payload = client_payload(program, modules)
            (folder / f"{phase}.py").write_bytes(program)
            with (folder / f"{phase}.log").open("xb") as log:
                try:
                    result = docker(*args, input=payload, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=phase_limit)
                except subprocess.TimeoutExpired:
                    docker("rm", "-f", name, stdin=subprocess.DEVNULL, capture_output=True)
                    raise
            results.append({"phase": phase, "exit": result.returncode, "sha256": hashlib.sha256(program).hexdigest(),
                            "stdin_sha256": hashlib.sha256(payload).hexdigest()})
            if result.returncode:
                break
    return {"runs": results, "exit": results[-1]["exit"], "client_image": client,
            "prebuilt_client_reused": reused, "client_phase_timeout_seconds": phase_limit}


def specification(name, description, extra=None, required=()):
    schema = {"type": "object", "properties": extra or {}, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": name == "engine_info", "destructiveHint": False,
                            "idempotentHint": name == "engine_info", "openWorldHint": name != "engine_info"}}


FIELDS = {
    "revision": {"type": "string", "description": "Full commit ID."},
    "stage": {"type": "integer", "minimum": 1, "maximum": 4},
    "checkout": {"type": "string", "description": "Name of a clean clone directly under reviews/."},
}
TOOLS = [
    specification("engine_info", "Read the container server version."),
    specification("check_revision", "Run the complete configured suite in isolation on a clean review clone. "
                  "Return command, exit status and fresh log and report locations.", FIELDS, FIELDS),
    specification("exercise_revision", "Build and start the committed service on an internal network. "
                  "Run a reviewer-authored Python client in a separate container with BASE_URL, httpx and "
                  "Playwright. Optionally restart the same service and run a second client. "
                  "Files are plain names directly under reviews/. Output goes to fresh logs.",
                  {**FIELDS, "client": {"type": "string"}, "after_restart": {"type": "string"}},
                  [*FIELDS, "client"]),
]


def call(args, name, params):
    spec = next((v["inputSchema"] for v in TOOLS if v["name"] == name), None)
    if (spec is None or not isinstance(params, dict) or
            set(params) - set(spec["properties"]) or set(spec.get("required", [])) - set(params)):
        raise Refused("Unsupported method or arguments.")
    if name == "engine_info":
        return engine_info()
    root, kit = args.root, args.kit
    revision, stage = params["revision"], params["stage"]
    clone = verify_input(root, revision, stage, params["checkout"])
    code = client_source(root, params["client"]) if name == "exercise_revision" else None
    after = client_source(root, params["after_restart"]) if "after_restart" in params else None
    manifest_count = verify_kit(kit, args.manifest)
    folder = checked_child(root, "checks") / ("run-" + uuid.uuid4().hex)
    folder.mkdir(mode=0o700)
    info = dict(operation=name, stage=stage, revision=revision, manifest_files=manifest_count,
                checkout=str(clone), evidence=str(folder))
    started = time.monotonic()
    try:
        if name == "check_revision":
            info.update(run_suite(kit, args.track, stage, clone, folder))
        else:
            modules = client_modules(kit, args.manifest, args.track, stage)
            info["client_modules"] = {k: hashlib.sha256(v).hexdigest() for k, v in modules.items()}
            info.update(run_client(stage, clone, folder, code, after, modules,
                                   getattr(args, "prebuilt_client", None)))
        verify_input(root, revision, stage, params["checkout"])
        verify_kit(kit, args.manifest)
    except Exception as error:
        # Preserve errors for diagnosis without sending private data back to the room.
        (folder / "error.log").write_text(str(error), encoding="utf-8")
        info["error"] = type(error).__name__
        if hasattr(error, "cleanup_error"):
            info["cleanup_error"] = error.cleanup_error
    info["elapsed_seconds"] = round(time.monotonic() - started, 2)
    (folder / "execution.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info


def dispatch(message, args):
    if not isinstance(message, dict) or "id" not in message:
        return None
    response = {"jsonrpc": "2.0", "id": message["id"]}
    method, params = message.get("method"), message.get("params", {})
    if not isinstance(params, dict):
        response["error"] = {"code": -32602, "message": "Invalid parameters"}
    elif method == "initialize":
        version = params.get("protocolVersion")
        response["result"] = {"protocolVersion": version if version in PROTOCOLS else PROTOCOLS[-1],
                              "capabilities": {"tools": {}},
                              "serverInfo": {"name": "review-checks", "version": "1.0.0"}}
    elif method == "ping":
        response["result"] = {}
    elif method == "tools/list":
        response["result"] = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            result = call(args, params.get("name"), params.get("arguments", {}))
        except Refused as error:
            result = {"error": str(error)}
        except Exception as error:
            result = {"error": type(error).__name__, "message": "Review tool could not verify the request."}
        response["result"] = {"content": [{"type": "text", "text": json.dumps(result)}],
                              "isError": "error" in result}
    else:
        response["error"] = {"code": -32601, "message": "Unsupported method"}
    return response


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--manifest", required=True, help="operator-pinned manifest SHA-256")
    parser.add_argument("--track", choices=("toy", "exposure"), required=True)
    parser.add_argument("--prebuilt-client", help="optional operator-pinned local client image ID")
    args = parser.parse_args()
    if args.prebuilt_client is not None and not IMAGE_ID.fullmatch(args.prebuilt_client):
        parser.error("Use the full immutable image ID, never a tag.")
    if (not sys.flags.isolated or not sys.platform.startswith("linux") or os.geteuid() == 0
            or not re.fullmatch("[a-f0-9]{64}", args.manifest)):
        parser.error("Use a non-root Linux account, isolated Python (-I) and a pinned manifest.")
    if (any(not p.is_dir() or p.resolve() != p for p in (args.root, args.kit))
            or args.root.is_relative_to(args.kit) or args.kit.is_relative_to(args.root)
            or os.access(args.kit, os.W_OK)):
        parser.error("Expected separate absolute directories and a read-only kit.")
    env = clean_environment()
    os.environ.clear()
    os.environ.update(env)
    os.umask(0o077)
    os.chdir(args.kit)
    sys.path.insert(0, str(args.kit))
    for line in sys.stdin.buffer:
        try:
            response = dispatch(json.loads(line), args)
        except (ValueError, RecursionError):
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}}
        if response:
            print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
