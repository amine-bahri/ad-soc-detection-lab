#!/usr/bin/env python3
"""Run the published and repaired rules on public logs of three domain controllers.

    git clone --depth 1 https://github.com/OTRF/Security-Datasets
    ~/d04/bin/python public_check.py Security-Datasets/datasets

These recordings contain simulated attacks, but none that uses the account of a DC from another machine.
So every match of the address rules is a false alarm.
"""
import json, sys, tarfile, zipfile
from pathlib import Path

import yaml
from replay import FIELDS, HERE, count, database, rule_sets, who

DCS = {"MORDORDC": "172.18.38.5", "HFDC01": "172.18.39.5", "NEWYORK": "10.0.0.4"}
EVENTS = ("4624", "4662", "4768", "4769")


def lines(path):
    if path.suffix == ".zip":
        try:
            archive = zipfile.ZipFile(path)
        except zipfile.BadZipFile:
            return
        for name in archive.namelist():
            if name.endswith(".json"):
                with archive.open(name) as f:
                    yield from f
    else:
        with tarfile.open(path) as archive:
            for member in archive:
                if member.isfile() and member.name.endswith(".json"):
                    yield from archive.extractfile(member)


def rows(folder):
    for path in sorted([*folder.rglob("*.zip"), *folder.rglob("*.tar.gz")]):
        for line in lines(path):
            if not any(e.encode() in line for e in EVENTS):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            event = str(d.get("EventID") or d.get("event_id"))
            host = str(d.get("Hostname") or d.get("Computer") or d.get("computer_name") or d.get("host") or "")
            host = host.split(".")[0].upper()
            if event in EVENTS and host in DCS:
                data = {**(d.get("event_data") or {}), **{k: v for k, v in d.items() if v is not None}}
                row = {f: data.get(f) for f in FIELDS}
                row.update(EventID=int(event), Computer=host, timestamp=d.get("@timestamp") or d.get("EventTime"))
                yield host, row


def main():
    logs = {dc: [] for dc in DCS}
    for host, row in rows(Path(sys.argv[1])):
        logs[host].append(row)
    dbs = {dc: database(r) for dc, r in logs.items()}
    for dc, db in dbs.items():
        events = dict(db.execute("SELECT EventID, COUNT(*) FROM logs GROUP BY EventID"))
        print(f"{dc}:", ", ".join(f"{events.get(int(e), 0)} x {e}" for e in EVENTS))
    config = yaml.safe_load((HERE / "lab-pipeline.yml").read_text())
    tables, behind = {}, {}
    for dc, address in DCS.items():
        config["vars"] = {"dc_machine_accounts": [dc + "$"], "dc_ip_addresses": [address, "::ffff:" + address]}
        values = HERE / f".{dc}.yml"
        values.write_text(yaml.safe_dump(config))
        for title, converted in rule_sets(values, HERE / "rules"):
            for rule, linked, sql in converted:
                tables.setdefault(title, {}).setdefault(rule, []).append(count(dbs[dc], linked, sql))
                behind.setdefault((title, rule), []).extend((dc, *w) for w in who(dbs[dc], linked, sql).items())
        values.unlink()
    for title, rules in tables.items():
        print(f"\n**{title}**\n\n| rule | {' | '.join(DCS)} | total |\n|---|{'---|' * (len(DCS) + 1)}")
        for rule, n in rules.items():
            print(f"| {rule} |", " | ".join(map(str, n)), f"| {sum(n)} |")
    print("\n**behind the published ticket rule (IPv4 and ::ffff: list)**\n")
    for (title, rule), found in behind.items():
        if title.endswith("::ffff: list") and rule.startswith("4769"):
            requests = {}
            for dc, line, n in found:
                key = (dc, line.split(" for ")[0])
                requests[key] = requests.get(key, 0) + n
            for (dc, account), n in sorted(requests.items(), key=lambda x: -x[1]):
                print(f"{n:4d} x {account} (asked {dc})")


if __name__ == "__main__":
    main()
