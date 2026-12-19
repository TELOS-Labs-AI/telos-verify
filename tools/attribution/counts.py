"""Print channel counts from saved registry JSON. No network access."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

CHANNELS = Path(__file__).resolve().parents[2] / "release/listings/channels.json"
SOURCES = {
    "pip": "pypistats",
    "brew": "github-release-download-count",
    "docker": "docker-hub-pull-count",
    "github-release": "github-release-download-count",
    "mcp-registry": "none",
}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def invalid_number(value):
    raise ValueError(f"invalid JSON number: {value}")


def snapshot(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields,
                      parse_constant=invalid_number)
    saved = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    return data, saved.strftime("%Y-%m-%dT%H:%M:%SZ")


def count_from(data, source, artifact):
    if source == "pypistats":
        if data["package"] != artifact:
            raise ValueError("wrong package")
        count = data["data"]["last_month"]
    elif source == "docker-hub-pull-count":
        if f"{data['namespace']}/{data['name']}" != artifact:
            raise ValueError("wrong repository")
        count = data["pull_count"]
    elif source == "github-release-download-count":
        asset, = (item for item in data["assets"] if item["name"] == artifact)
        count = asset["download_count"]
    elif source == "brew-analytics":
        row, = (item for item in data["items"] if item["formula"] == artifact)
        count = row["count"]
        if isinstance(count, str):
            if not re.fullmatch(r"[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+", count):
                raise ValueError("invalid install count")
            count = int(count.replace(",", ""))
    else:
        raise ValueError("unknown source")
    if type(count) is not int or count < 0:
        raise ValueError("expected a nonnegative integer")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory of saved JSON responses")
    args = parser.parse_args()
    try:
        channels = json.loads(CHANNELS.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        if channels.keys() != SOURCES.keys():
            raise ValueError("missing or unknown channel")
        rows = []
        for name, info in channels.items():
            if any(not isinstance(value, str) for value in info.values()):
                raise ValueError(f"expected string fields for {name}")
            if info["count_source"] != SOURCES[name]:
                raise ValueError(f"invalid count_source for {name}")
            rows.append((name, info["artifact"], info["count_source"]))
        # Homebrew installs and GitHub downloads measure different operations.
        rows.append(("brew", channels["brew"]["tap_formula"], "brew-analytics"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        print(f"channels: {error}", file=sys.stderr)
        return 2

    print("channel", "artifact", "count", "source", "as-of", sep="\t")
    rc = 0
    snapshots = {}
    for name, artifact, source in sorted(rows):
        count, as_of = "unavailable", "-"
        if source != "none":
            try:
                if source not in snapshots:
                    snapshots[source] = snapshot(args.directory / f"{source}.json")
                data, as_of = snapshots[source]
                count = count_from(data, source, artifact)
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                rc = 2
        print(name, artifact, count, source, as_of, sep="\t")
    return rc


if __name__ == "__main__":
    sys.exit(main())
