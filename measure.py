"""Repeat the BIM 525 measurements with Python 3.10+ and Docker."""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

TRIVY = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
GRYPE = "anchore/grype@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
ALPINE = "alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
LEVELS = "Critical High Medium Low Negligible Unknown".split()
TAGS = ("u1", "u2", "a2", "d2")


def docker(*args):
    result = subprocess.run(["docker", *args], check=True, stdout=subprocess.PIPE)
    return result.stdout.decode("utf-8").strip()


def now():
    return datetime.now(timezone.utc)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def summarize(tool, data):
    if tool == "trivy":
        items = [(v["VulnerabilityID"], v["Severity"])
                 for result in data["Results"] for v in result.get("Vulnerabilities", [])]
        image = data["Metadata"]["ImageID"]
    else:
        items = [(m["vulnerability"]["id"], m["vulnerability"]["severity"])
                 for m in data["matches"]]
        image = data["source"]["target"]["imageID"]
    ids = {key.upper() for key, _ in items}
    counts = Counter(level.title() for _, level in items)
    if counts.keys() - set(LEVELS):
        raise ValueError(f"Unexpected severity: {counts}")
    cves = {key for key in ids if re.fullmatch(r"CVE-\d{4}-\d{4,}", key)}
    return image, {**{level: counts[level] for level in LEVELS},
                   "findings": len(items), "unique_ids": len(ids), "unique_cves": len(cves)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy-cache", default="bim525-trivy-cache")
    parser.add_argument("--grype-cache", default="bim525-grype-cache")
    parser.add_argument("--offline", action="store_true", help="Reuse prepared databases")
    args = parser.parse_args()
    trivy = ["-v", args.trivy_cache + ":/root/.cache/trivy"]
    grype = ["-v", args.grype_cache + ":/db", "-e", "GRYPE_DB_CACHE_DIR=/db",
             "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", "-e", "GOMAXPROCS=2"]
    for image in (TRIVY, GRYPE, ALPINE):
        if args.offline:
            docker("image", "inspect", "--format", "{{.Id}}", image)
        else:
            docker("pull", "--platform", "linux/amd64", image)
    if not args.offline:
        docker("run", "--rm", *trivy, TRIVY, "image", "--download-db-only", "--no-progress")
        docker("run", "--rm", *grype, GRYPE, "db", "update")
    start = now()
    output = Path("rerun").resolve() / start.strftime("%Y%m%dT%H%M%S%fZ")
    output.mkdir(parents=True)
    print(output, flush=True)
    run = ["run", "--rm", "--pull=never", "--network", "none"]
    snapshot = docker(*run, *trivy, TRIVY, "--version")
    if "UpdatedAt" not in snapshot:
        raise ValueError("Missing Trivy database timestamp")
    meta = {"started_utc": start.isoformat(), "trivy": TRIVY, "grype": GRYPE,
            "trivy_status": snapshot, "images": {}, "docker": docker("version", "--format", "{{.Server.Version}}")}
    rows = []
    for tag in TAGS:
        ref = "go-app:" + tag
        print(ref, flush=True)
        info = json.loads(docker("image", "inspect", ref))[0]
        if (info["Os"], info["Architecture"]) != ("linux", "amd64"):
            raise ValueError(f"Expected linux/amd64: {ref}")
        size = info["Size"]
        entry = {"id": info["Id"], "bytes": size, "layers": info["RootFS"]["Layers"]}
        meta["images"][tag] = entry
        history = docker("history", "--no-trunc", "--human=false", "--format", "{{json .}}", info["Id"])
        (output / f"{tag}-layers.jsonl").write_text(history + "\n", encoding="utf8")
        archive = output / f"{tag}.tar"
        docker("save", "-o", archive, ref)
        if docker("image", "inspect", "--format", "{{.Id}}", ref) != info["Id"]:
            raise ValueError(f"Tag changed during export: {ref}")
        entry["archive_sha256"] = sha256(archive)
        holder = docker("create", "--network", "none", "-v", "/input", ALPINE, "true")
        try:
            docker("cp", archive, holder + ":/input/image.tar")
            mount = ["--volumes-from", holder + ":ro"]
            if docker(*run, *mount, ALPINE, "sha256sum", "/input/image.tar").split()[0] != entry["archive_sha256"]:
                raise ValueError("Archive copy mismatch")
            commands = {
                "trivy": [*trivy, TRIVY, "image", "--input", "/input/image.tar", "--offline-scan",
                          "--skip-db-update", "--scanners", "vuln", "--no-progress", "--format", "json"],
                "grype": [*grype, "-e", "GRYPE_DB_AUTO_UPDATE=false", GRYPE,
                          "docker-archive:/input/image.tar", "-o", "json"],
            }
            for tool, command in commands.items():
                print(tool, now().isoformat(), flush=True)
                path = output / f"{tool}-{tag}.json"
                with path.open("wb") as report, path.with_suffix(".log").open("wb") as log:
                    subprocess.run(["docker", *run, *mount, *command], stdout=report, stderr=log, check=True)
                data = json.loads(path.read_bytes())
                config, counts = summarize(tool, data)
                if not config or entry.setdefault("config_id", config) != config:
                    raise ValueError(f"Scanner image mismatch: {ref}")
                if tool == "grype":
                    status = data["descriptor"]["db"]["status"]
                    if not status["valid"] or not status["built"] or meta.setdefault("grype_status", status) != status:
                        raise ValueError("Grype database invalid or changed")
                    meta["grype_version"] = data["descriptor"]["version"]
                rows.append({"image": tag, "bytes": size, "MB": round(size/1000000, 6),
                             "MiB": round(size/1048576, 6), "scanner": tool, **counts})
        finally:
            docker("rm", "-v", holder)
        if docker(*run, *trivy, TRIVY, "--version") != snapshot:
            raise ValueError("Trivy database changed")
    end = now()
    if end.date() != start.date():
        raise ValueError("UTC day changed; repeat the measurements")
    meta["finished_utc"] = end.isoformat()
    (output / "run.json").write_text(json.dumps(meta, indent=2), encoding="utf8")
    with tempfile.NamedTemporaryFile(mode="w", dir=output, newline="", delete=False, encoding="utf8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    Path(f.name).replace(output / "summary.csv")
    print("OK", output / "summary.csv")


if __name__ == "__main__":
    main()
