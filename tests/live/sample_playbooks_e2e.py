"""
End-to-end proof for the FortiEDR use-case collection (new and changed playbooks).

Deploys every playbook of the "Use Cases" collection in playbooks/playbooks.json
with pyfsr upsert_playbooks() (create-or-update, never replace; one row per call)
onto a live FortiSOAR whose default "fortinet-fortiedrv2" configuration reaches a
FortiEDR console. The Data Ingestion chain in the same file is never touched. Then runs:

  * Exception Policy Review        read only
  * Blocklist IP Set Refresh       creates an IP set named for this run and deletes it
  * Hunt to Verified Containment   with a hash nothing carries (no-hit path), and,
                                   when --known-hash is given, with a hash that has
                                   events, answering the approval with "Skip Isolation"

Safety:
  * Isolation is never run live: the isolate branch is reached only by approving, and
    this harness always answers "Skip Isolation". A real endpoint is not ours to cut off.
  * Only the IP set this run creates is deleted, and the run names it.

Usage:
    python tests/live/sample_playbooks_e2e.py --fsr-alias <pyfsr registry alias> \\
        --org-name <FortiEDR organization name> [--known-hash <sha256 with events>]
"""
import argparse
import hashlib
import json
import pathlib
import sys
import time

from pyfsr.instances import InstanceRegistry

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
PLAYBOOKS_JSON = HERE / "playbooks" / "playbooks.json"
COLLECTION_SUFFIX = "Use Cases"


def all_rows():
    doc = json.loads(PLAYBOOKS_JSON.read_text())
    rows = []
    for collection in doc["data"]:
        if COLLECTION_SUFFIX not in collection["name"]:
            continue  # the ingestion chain is not this harness's to deploy
        for wf in collection["workflows"]:
            wf["_collection_name"] = collection["name"]
            rows.append(wf)
    return rows


def run_case(fsr, uuid, env, answers, timeout):
    t0 = time.time()
    r = fsr.playbooks.run_and_wait(playbook_uuid=uuid, env=env, answers=answers, timeout=timeout)
    if r.status != "finished":
        return "FAIL", f"run {r.pk} ended {r.status}: {r.failure}", r.pk
    return "PASS", f"run {r.pk} finished [{time.time() - t0:.0f}s]", r.pk


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--org-name", required=True)
    p.add_argument("--known-hash", help="a file hash with events on the FortiEDR console")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--skip-deploy", action="store_true", help="playbooks are already upserted")
    a = p.parse_args()

    fsr = InstanceRegistry.load().client(a.fsr_alias)
    rows = all_rows()
    if not a.skip_deploy:
        # One row per call: a batch of the whole collection stalls on the box.
        for row in rows:
            print("deployed:", row["name"], fsr.playbooks.upsert_playbooks([row]), flush=True)
    fsr.system_settings.set_playbook_debug_logging(True)
    uuids = {w["name"]: w["uuid"] for w in rows}
    stamp = str(int(time.time()))
    no_hit_hash = hashlib.sha256(f"soar-e2e-{stamp}".encode()).hexdigest()
    skip = {"Isolation Approval": {"option": "Skip Isolation", "inputs": {"decision_note": "e2e: isolation not exercised"}}}

    cases = [
        ("FortiEDR v2 > Exception Policy Review", {}, None),
        ("FortiEDR v2 > Blocklist IP Set Refresh",
         {"set_name": f"soar-e2e-ipset-{stamp}", "ip_list": "192.0.2.10,192.0.2.11",
          "description": "soar e2e", "org_name": a.org_name, "exclude_ips": "", "retire": True}, None),
        ("FortiEDR v2 > Hunt to Verified Containment", {"file_hash": no_hit_hash}, None),
    ]
    if a.known_hash:
        cases.append(("FortiEDR v2 > Hunt to Verified Containment", {"file_hash": a.known_hash}, skip))

    results = []
    for name, env, answers in cases:
        label = name + (" (known hash)" if env.get("file_hash") == a.known_hash and a.known_hash else "")
        try:
            status, detail, _ = run_case(fsr, uuids[name], env, answers, a.timeout)
        except Exception as exc:
            status, detail = "FAIL", f"{type(exc).__name__}: {str(exc)[:300]}"
        results.append((label, status, detail))
        print(f"{status:<5} {label}: {detail}", flush=True)
    fsr.system_settings.set_playbook_debug_logging(False)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{len(results) - len(fails)} passed, {len(fails)} failed, "
          f"{len(uuids) - len({r[0] for r in results})} playbooks not run live")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
