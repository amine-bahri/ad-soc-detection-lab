#!/usr/bin/env python3
"""Replay recorded Windows Security events against Sigma rules and count the matches.

Install once:   python3 -m venv ~/d04 && ~/d04/bin/pip install evtx pysigma pysigma-backend-sqlite
Scoreboard:     ~/d04/bin/python replay.py evidence/*.evtx
Who matched:    ~/d04/bin/python replay.py --who evidence/*.evtx

Input: .evtx files exported from the DC, or files of raw <Event> XML exported from Splunk.
The DC accounts and addresses are read from lab-pipeline.yml.
"""
import argparse, json, re, sqlite3
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree as ET

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

HERE = Path(__file__).resolve().parent
FIELDS = ["timestamp", "EventID", "Computer", "TargetUserName", "TargetUserSid", "TargetLogonId", "IpAddress",
          "AuthenticationPackageName", "LogonType", "ServiceName", "Status", "TicketOptions",
          "SubjectUserName", "SubjectUserSid", "SubjectDomainName", "SubjectLogonId", "Properties"]


def from_evtx(path):
    from evtx import PyEvtxParser
    for rec in PyEvtxParser(str(path)).records_json():
        event = json.loads(rec["data"])["Event"]
        eid = event["System"]["EventID"]
        row = {k: v for k, v in (event.get("EventData") or {}).items() if k in FIELDS}
        row.update(EventID=eid if isinstance(eid, int) else int(eid["#text"]), Computer=event["System"]["Computer"],
                   timestamp=rec["timestamp"].replace(" UTC", ""))
        yield row


def from_xml(path):
    for text in re.findall(r"<Event[ >].*?</Event>", Path(path).read_text(errors="replace"), re.S):
        event = ET.fromstring(re.sub(r"\sxmlns=(['\"]).*?\1", "", text, count=1))
        row = {d.get("Name"): d.text or "" for d in event.iter("Data") if d.get("Name") in FIELDS}
        row.update(EventID=int(event.findtext("System/EventID")), Computer=event.findtext("System/Computer"),
                   timestamp=event.find("System/TimeCreated").get("SystemTime"))
        yield row


def database(rows):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (%s)" % ", ".join(f'"{f}" COLLATE NOCASE' for f in FIELDS))
    clean = lambda v: json.dumps(v) if isinstance(v, (list, dict)) else v
    db.executemany("INSERT INTO logs VALUES (%s)" % ",".join("?" * len(FIELDS)),
                   ([clean(r.get(f)) for f in FIELDS] for r in rows))
    return db


def load(path):
    return database(from_evtx(path) if str(path).lower().endswith(".evtx") else from_xml(path))


def rule_sets(values, rules):
    """Published rules with the address list as people usually write it, then with both forms, then the repaired ones."""
    full = yaml.safe_load(Path(values).read_text())
    ipv4 = json.loads(json.dumps(full))
    ipv4["vars"]["dc_ip_addresses"] = [a for a in full["vars"]["dc_ip_addresses"] if not a.startswith("::ffff:")]
    for name, folder, config in (("published, IPv4 list", "published", ipv4),
                                 ("published, IPv4 and ::ffff: list", "published", full),
                                 ("repaired", "repaired", full)):
        backend = sqliteBackend(processing_pipeline=ProcessingPipeline.from_yaml(yaml.safe_dump(config)))
        converted = []
        for file in sorted((Path(rules) / folder).glob("*.yml")):
            docs = list(yaml.safe_load_all(file.read_text()))
            event = docs[0]["detection"]["selection"]["EventID"]
            sql = backend.convert(SigmaCollection.from_yaml(file.read_text()))[-1].replace("<TABLE_NAME>", "logs")
            converted.append((f"{'4662+4624' if len(docs) > 1 else event} {docs[-1]['title']}", len(docs) > 1, sql))
        yield name, converted


def count(db, linked, sql):
    """A linked rule is counted in sessions (LogonId), the others in events."""
    return db.execute(f"SELECT COUNT({'DISTINCT group_keys' if linked else '*'}) FROM ({sql})").fetchone()[0]


def who(db, linked, sql):
    if linked:
        return Counter(row[0] for row in db.execute(f"SELECT DISTINCT group_keys FROM ({sql})"))
    return Counter(" ".join(str(c) for c in row if c) for row in db.execute(
        f"""SELECT CASE WHEN EventID=4662 THEN SubjectUserName ELSE TargetUserName END,
                   CASE WHEN EventID=4769 THEN 'for ' || ServiceName END, 'from ' || IpAddress,
                   AuthenticationPackageName, TicketOptions FROM ({sql})"""))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--values", default=HERE / "lab-pipeline.yml", help="DC accounts and addresses")
    a.add_argument("--rules", default=HERE / "rules", help="folder holding published/ and repaired/")
    a.add_argument("--who", action="store_true", help="also list the accounts and addresses behind each number")
    a.add_argument("files", nargs="+")
    o = a.parse_args()
    dbs = {Path(f).stem: load(f) for f in o.files}
    for name, db in dbs.items():
        events = dict(db.execute("SELECT EventID, COUNT(*) FROM logs GROUP BY EventID"))
        print(f"{name}:", ", ".join(f"{events.get(i, 0)} x {i}" for i in (4624, 4662, 4768, 4769)))
    for title, converted in rule_sets(o.values, o.rules):
        print(f"\n**{title}**\n\n| rule | {' | '.join(dbs)} |\n|---|{'---|' * len(dbs)}")
        for rule, linked, sql in converted:
            print(f"| {rule} |", " | ".join(str(count(db, linked, sql)) for db in dbs.values()), "|")
            if o.who:
                for name, db in dbs.items():
                    for line, n in who(db, linked, sql).most_common(8):
                        print(f"    {name}: {n} x {line}")


if __name__ == "__main__":
    main()
