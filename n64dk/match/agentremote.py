"""Builds of the model stage's tools on another machine (``[agent.build_host]``).

A model session needs little memory; its builds are what load a machine.  With a build host
configured, every compile the agent tools make (``Workspace.build``: the agent's draft/try/exact
calls, the stage's own work-order and verdict builds, the declared-symbol table) runs on that
host instead, through the host's own job runner (its machine lock, memory cap and timeout).
The project and kit must be mirrored there at the same absolute paths; the folder of each
source built is copied over before the build, and the object comes back to be compared here,
so every verdict is still reached on this machine from the object's bytes.

    [agent.build_host]
    host = "transfer"                                      # an ssh destination
    runner = "~/.cache/n64dk-lab/tools/job.sh agent_build 2G 600"   # takes that machine's lock
    setup = ". ~/.cache/n64dk-lab/env.sh; export N64DK_TOOLCHAIN=~/.cache/n64dk-lab/toolroot"
    python = "~/.cache/n64dk-lab/venv/bin/python"
    pythonpath = "~/.cache/n64dk-lab/r12"

On the host the build runs with ``N64DK_AGENT_LOCAL_BUILD=1`` (never forwarded again).
``N64DK_AGENT_BUILD_HOST`` picks this process's host (or ``local``), so partitions of one project
(``agent-stage --from-run --part I/N``) can build on different machines and share one state and lessons file.
"""
from __future__ import annotations

import base64
import json
import os
import shlex
import sys
from dataclasses import asdict
from pathlib import Path

LOCAL = "N64DK_AGENT_LOCAL_BUILD"
HOST_ENV = "N64DK_AGENT_BUILD_HOST"        # this process's build host ("local": build here), overriding the table
MARK = "N64DK-REMOTE-BUILD "
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ControlMaster=auto",
       "-o", "ControlPath=~/.ssh/n64dk-%r@%h:%p", "-o", "ControlPersist=600"]


def configured(agent: dict) -> dict | None:
    """The build host table, unless this process is itself the host's build."""
    if os.environ.get(LOCAL) == "1":
        return None
    table = agent.get("build_host")
    override = os.environ.get(HOST_ENV, "").strip()
    if override == "local":
        return None
    if override and isinstance(table, dict):
        # one project, several stage processes building on different machines (a --part each): the
        # host is per process, the rest of the table (runner, setup, paths) shared
        return {**table, "host": override}
    return table if isinstance(table, dict) and table.get("host") else None


def _sync(host: str, folder: Path, timeout: float = 300) -> None:
    from .. import safety
    rsh = " ".join(shlex.quote(a) for a in SSH)
    done = safety.run_tool(["rsync", "-a", "--mkpath", "-e", rsh, f"{folder}/", f"{host}:{folder}/"],
                           kind="light", capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise OSError(f"copying {folder} to {host} failed: {done.stderr.strip()[-300:]}")


def remote_build(table: dict, project: Path, path: Path, spec, workdir: Path) -> Path:
    """Build ``path`` under ``spec`` on the host; returns the object, copied into ``workdir``."""
    from .pipeline import BuildError
    host = str(table["host"])
    path, workdir = Path(path).resolve(), Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    _sync(host, path.parent)
    payload = base64.b64encode(json.dumps(dict(project=str(project), source=str(path),
                                               spec=asdict(spec))).encode()).decode()
    inner = (f"{LOCAL}=1 PYTHONPATH={table.get('pythonpath', '')} "
             f"{table.get('python', 'python3')} -B -m n64dk.match.agentremote {payload}")
    command = f"{table.get('setup', 'true')}; {table.get('runner', '')} bash -c {shlex.quote(inner)}"
    from .. import safety
    # the build itself runs (and is limited) on the host under its own job runner; here it is a client
    done = safety.run_tool([*SSH, host, command], kind="light", capture_output=True, text=True,
                           timeout=float(table.get("timeout", 900)))
    line = next((x for x in reversed(done.stdout.splitlines()) if x.startswith(MARK)), None)
    if line is None:
        raise BuildError(f"remote build on {host} gave no result (exit {done.returncode}): "
                         f"{(done.stdout + done.stderr).strip()[-400:]}")
    result = json.loads(line[len(MARK):])
    if result.get("error"):
        raise BuildError(result["error"])
    obj = workdir / Path(result["object"]).name
    obj.write_bytes(base64.b64decode(result["bytes"]))
    return obj


def _main(argv: list[str]) -> int:
    """On the host: build one source and print the object (base64) on one marked line."""
    import tempfile
    from .pipeline import BuildSpec, build
    from .toolchain import load_config
    job = json.loads(base64.b64decode(argv[0]))
    spec = BuildSpec(**job["spec"])
    try:
        with tempfile.TemporaryDirectory(prefix="n64dk-remote-build-") as tmp:
            obj = Path(build(Path(job["source"]), spec, load_config(Path(job["project"])), Path(tmp)))
            print(MARK + json.dumps(dict(object=obj.name, bytes=base64.b64encode(obj.read_bytes()).decode())))
    except Exception as error:  # noqa: BLE001 - reported to the caller, which raises BuildError
        print(MARK + json.dumps(dict(error=str(error)[-4000:])))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
