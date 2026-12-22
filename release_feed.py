"""Fetch signed patch metadata and verified images from the public GitHub release feed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request

REPO = "repos/apb-hello-world/kivo-cloud/releases"


def request(path,binary=False):
    accept="application/octet-stream" if binary else "application/vnd.github+json"
    req=urllib.request.Request("https://api.github.com/"+REPO+path,
        headers={"Accept":accept,"User-Agent":"Kivo-Cloud-Updater"})
    return urllib.request.urlopen(req,timeout=45)


def api(path,binary=False):
    limit=16384 if binary else 8*1024*1024
    with request(path,binary) as response:
        content=response.read(limit+1)
    if len(content)>limit:
        raise ValueError("Oversized GitHub response")
    return content


def stream_image(asset,out):
    remaining=asset["size"]
    with request("/assets/"+str(int(asset["id"])),True) as response:
        while remaining:
            chunk=response.read(min(1024*1024,remaining))
            if not chunk:
                raise ValueError("Truncated image")
            out.write(chunk)
            remaining-=len(chunk)
        if response.read(1):
            raise ValueError("Oversized image")


def number(value):
    if not re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}(?:\.[0-9]{1,8})?", value):
        raise ValueError("Invalid release version")
    return tuple(map(int,value.split(".")))


def check_archive(data, path):
    if (data["archive"] != "cloud-"+data["version"]+".tar.gz"
            or not 0 < data["bytes"] <= 1024**3 or path.stat().st_size != data["bytes"]):
        raise ValueError("Unexpected image size or filename")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream,"sha256").hexdigest()
    if digest != data["sha256"]:
        raise ValueError("Image checksum mismatch")


def image(data, assets, stage):
    name = "cloud-"+data["version"]+".tar.gz"
    asset = assets[name]
    if (asset["state"]!="uploaded" or asset["size"]!=data["bytes"]
            or not 0 < data["bytes"] <= 1024**3 or data["archive"]!=name):
        raise ValueError("Invalid image asset")
    with (stage/name).open("xb") as out:
        stream_image(asset,out)
    check_archive(data,stage/name)


def fetch(channel, base, project, platform, key, folder):
    if channel not in ("stable","preview"):
        raise ValueError("Invalid channel")
    current=number(base)
    options=[]
    for page in range(1, 11):
        batch=json.loads(api(f"?per_page=100&page={page}"))
        for row in batch:
            tag=re.fullmatch(r"cloud-v([0-9]+\.[0-9]+\.[0-9]+)(-preview)?",row["tag_name"])
            if (not tag or row["draft"] or row["prerelease"]!=(channel=="preview")
                    or bool(tag[2])!=(channel=="preview")):
                continue
            version=tag[1]
            if number(version)>current and any(a["name"]=="cloud-"+version+".tar.gz" for a in row["assets"]):
                options.append((version,row))
        if len(batch)<100:
            break
    else:
        raise ValueError("Release list exceeds pagination limit")
    for version,row in sorted(options,key=lambda item:number(item[0])):
        dest=stage_release(channel,base,project,platform,key,folder,version,row)
        if dest:
            return dest
    print("No matching release")


def stage_release(channel,base,project,platform,key,folder,version,row):
    assets = {a["name"]: a for a in row["assets"]}
    def download(name, limit):
        a = assets[name]
        if a["state"] != "uploaded" or not 0 < a["size"] <= limit:
            raise ValueError("Invalid asset")
        data = api(f"/assets/{int(a['id'])}", True)
        if len(data) != a["size"]:
            raise ValueError("Incomplete asset")
        return data
    raw = download("release.json", 16384)
    sig = download("release.sig", 1024)
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / row["tag_name"]
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        stage = Path(tmp) / "verified"
        stage.mkdir()
        signature = stage / "release.sig"
        signature.write_bytes(sig)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key),
                        "-signature", str(signature)], input=raw, check=True, timeout=10)
        data = json.loads(raw)
        expected = {"version": version, "from": base, "channel": channel,
                    "platform": platform, "project": data["project"], "protocol": 1, "migration": "none"}
        if data.get("from")!=base or data.get("platform")!=platform or data.get("project") not in (project,"*"):
            return
        if not expected.items() <= data.items():
            raise ValueError("Signed release does not match destination")
        (stage / "release.json").write_bytes(raw)
        if dest.exists():
            if any((dest / f).read_bytes() != (stage / f).read_bytes()
                   for f in ("release.json", "release.sig")):
                raise ValueError("Existing release changed")
            check_archive(data,dest/("cloud-"+version+".tar.gz"))
        else:
            image(data,assets,stage)
            stage.rename(dest)
    print("Verified", dest)
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", choices=["stable", "preview"], default="stable")
    parser.add_argument("--base", default="49.3")
    parser.add_argument("--project", required=True)
    parser.add_argument("--platform", choices=["linux-amd64", "linux-arm64"], required=True)
    parser.add_argument("--key", type=Path, default=Path("release.pub"))
    parser.add_argument("--output", type=Path, default=Path("incoming"))
    args = parser.parse_args()
    os.umask(0o077)
    fetch(args.channel, args.base, args.project, args.platform, args.key, args.output)
