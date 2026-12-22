"""Start a new isolated Compose project, refusing existing deployments."""
import argparse
import json
from pathlib import Path
import os
import re
import subprocess
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("project")
    parser.add_argument("--port", type=int, default=18490)
    args = parser.parse_args()
    if not re.fullmatch("[a-z][a-z0-9_-]{1,48}", args.project) or not 1024 <= args.port <= 65535:
        parser.error("Use a lowercase project name and a port from 1024 to 65535")
    os.chdir(Path(__file__).resolve().parent)
    os.umask(0o077)
    if any(k.startswith(("KIVO_", "COMPOSE_")) for k in os.environ) or list(Path().glob("compose.override.*")):
        parser.error("Use a clean environment and project directory")
    docker = lambda *cmd: subprocess.check_output(["docker", *cmd], text=True).strip()
    label = "label=com.docker.compose.project=" + args.project
    volumes = docker("volume", "ls", "-q").splitlines()
    if (docker("ps", "-aq", "--filter", label) or docker("volume","ls","-q","--filter",label)
            or any(args.project + "_" + v in volumes for v in ("cloud-data", "cloud-backups"))):
        parser.error("Project already exists. Use a fresh name.")
    with Path(".env").open("x") as env:
        env.write(f"COMPOSE_PROJECT_NAME={args.project}\nKIVO_PORT={args.port}\nKIVO_IMAGE=kivo-cloud:49.3\n")
    subprocess.run(["docker","compose","up","--no-build","--pull","never","-d","--wait",
                    "--wait-timeout","90"], check=True)
    request = urllib.request.Request(f"http://127.0.0.1:{args.port}/v1/setup",
                                     headers={"X-Kivo-Storage":"1"})
    with urllib.request.urlopen(request,timeout=5) as response:
        state = json.load(response)
    if state.get("setup") != "ready" or state.get("version") != "49.3" or state.get("protocol") != 1:
        raise RuntimeError("Unexpected setup state")
    print("Ready on loopback port", args.port, "for HTTPS proxy and owner setup")


if __name__ == "__main__":
    main()
