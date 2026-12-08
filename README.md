# fortinet-fortiedrv2

A FortiSOAR connector for Fortinet FortiEDR: a v2 rebuild of the shipped
`fortinet-fortiedr` 2.1.0 connector with pydantic models, fixed ingestion
semantics, and console-incident operations.

## Why v2: the "no incidents found" ingestion defect

FortiEDR correlates a re-detection of the same process into the **existing**
event: the event's `firstSeen` stays pinned at the first detection and only
`lastSeen` moves (verified live: a `control.exe` event kept absorbing
re-detections for weeks while its incident grew past ten events). The
shipped connector's ingestion playbooks query the pull
window on `firstSeenFrom` and leave `lastSeenFrom` blank, so a scheduled pull
after any re-detection finds **zero** new events -- the ingestion report says
"no incidents found" while the FortiEDR console shows a live incident.

This connector reads the window on **Last Seen** by default (every event
created *or* re-triggered inside the window) and deduplicates through the
ingest playbook's upsert: `sourceId = eventId`, so a window read twice
updates its alerts instead of duplicating them. The created-only behavior
remains selectable ("First Seen (creations only)") for deployments that
want it.

## Operations

- All 31 shipped `fortinet-fortiedr` operations, same names and endpoint
  semantics, so a playbook can be repointed one operation at a time.
- `ingest_events` -- windowed, paginated fetch returning alert payloads;
  `time_field` selects the Last Seen / First Seen window axis.
- `get_incidents`, `get_incident_by_id`, `get_incident_events` -- the
  console-tier incidents (the objects the FortiEDR UI groups events by).
  `get_incidents` carries two OPTIONAL enrichment checkboxes that fan out
  per incident inside the one call: Include Events attaches the incident's
  linked events, and Include Process Detail re-reads its newest linked
  event through the event API (`latestEvent`, the full process identity:
  path, type, owner, users, destinations, rules, threat, collector
  ip/OS/group). Both are fail-soft per incident and off by default.
- `delete_exception` -- the API's `exceptions/delete` endpoint, which the
  shipped connector never exposed; without it an exception created for an
  event was permanent for playbook purposes. Exception IDs are required
  unless `Delete All` is explicitly True (mass delete by filters).
- Event reads return parsed `firstSeenEpoch` / `lastSeenEpoch` twins (UTC)
  alongside the raw timestamps.

Events map to alert payloads whose `description` is a rich-text card (bold
headline, severity/classification/action chips, a hairline detail table --
inline styles only, matching the FortiSOAR alert description sanitizer).

Deviations from 2.1.0 are deliberate fixes and each is commented in the
source; the release notes list them.

## Layout

```
connector.py        FortiSOAR entry point
client.py           HTTP client (the only module that touches requests)
operations.py       operation handlers (36 operations)
models.py           pydantic models for events / incidents / collectors ...
field_mapping.py    event -> alert payload mapping (picklist-safe)
ingestion.py        the windowed fetch behind ingest_events
info.json           manifest (regenerate with python3 scripts/gen_info.py)
playbooks/          playbooks.yaml + use_cases.yaml -> build.py -> playbooks.json
tests/              offline suite (responses-mocked) + opt-in live suite
scripts/package.sh  builds the installable .tgz from git ls-files
```

## Testing

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r tests/requirements.txt
.venv/bin/pytest tests/test_offline.py     # offline: no appliance needed

cp .env.template .env.live                 # fill in, gitignored
.venv/bin/pytest tests/test_live.py --live # read-only against a tenant
```

The offline suite pins the exact REST request each operation makes, the
Last-Seen-first ingestion window, the playbook/wizard contract, the
client-method boundary (an AST test, because offline mocks hide a renamed
method until a live box fails mid-run), and latin-1 encoding safety.
`tests/test_use_cases.py` pins the use-case collection's own contract (it sits
beside the chain and is never wizard-visible, every step runs on the default
configuration, task fields stay appliance-neutral) and the hygiene gates.

There are two live suites, both opt-in with `--live`:

- `tests/test_live.py` is read-only: it never creates, updates, deletes,
  isolates, or remediates anything on the tenant.
- `tests/test_live_ops.py` exercises **every** operation, including narrow,
  state-restoring round trips (read toggle, isolate/unisolate, collector
  group, IP set create/update/delete) on an approved sacrificial collector
  and event. Its last test gates that the session really executed all 36
  operations.

The mutating suite takes its targets from `.env.live` keys (documented in
`.env.template`): `EDR_ROUNDTRIP_COLLECTOR` (collector approved for the
isolate/move/state exercises), `EDR_DEMO_EVENT_ID` (a long-lived event
whose pinned `firstSeen` proves the ingestion semantics) and
`EDR_SACRIFICIAL_EVENT_ID` (event approved to carry the exception round
trip, which the suite also removes through `delete_exception`). All three
are optional and tenant-specific; a suite that does not know a target
skips the tests that need it instead of guessing.

Run both together:

```bash
.venv/bin/pytest tests/test_live.py tests/test_live_ops.py --live
```

## Packaging

`scripts/package.sh` builds `dist/fortinet-fortiedrv2-<version>.tgz` from
`git ls-files` (version dots become underscores: the FortiSOAR installer
misroutes a filename with more than one dot).

## Live box: install and verify

`scripts/install_to_fsr.py` installs the built bundle on a FortiSOAR box with
`$replace`, recycles the integrations workers (an upgrade keeps serving the
old in-process module otherwise), and creates/refreshes a configuration and
health-checks it. Installing needs JWT auth -- a username/password pyfsr
alias; an API key is not a JWT and stalls at Draft, which pyfsr refuses up
front:

```bash
python scripts/install_to_fsr.py --instance <pyfsr-alias> --with-config
```

The installer also ensures -- idempotently -- the two appliance settings the
use-case playbooks' inline-Python steps need: Custom Code Execution on, and a
default Code Snippet configuration. An appliance missing either refuses the
sweep/digest/fleet snippet step with `INTEGRATION-12` or the Custom Code
Execution message (live-caught on 8.0.1).

`scripts/verify_ingestion.py` walks the data ingestion chain end to end with
the same calls the Data Ingestion Wizard's Finish makes: get-or-create the
per-configuration ingestion collection, write the Initial Backfill Range into
the cloned Fetch exactly the way the confirm step does, fire
*Trigger Ingestion Now* twice, and assert the contract the chain promises --
alerts keyed `sourceId == eventId`, the rich-text card stored unescaped,
pinned-firstSeen re-detections ingested (the defect v2 exists to fix), upsert
dedup across passes, and the watermark advancing every pass:

```bash
python scripts/verify_ingestion.py --instance <pyfsr-alias>
```

Both scripts run under a pyfsr environment (its checkout's `.venv`); targets
resolve from `~/.pyfsr/instances.toml` and the `EDR_*` environment from
`.env.live`.

## Playbooks

`playbooks/playbooks.yaml` (the ingestion chain) and
`playbooks/use_cases.yaml` (the operational use cases) are the sources of
truth. Rebuild the compiled JSON with `python3 playbooks/build.py` (requires
the fsrpb compiler); it compiles both and emits one `playbooks.json` listing
two collections, both stamped with the version from `info.json`. Never
hand-edit the JSON.

**The Data Ingestion chain** -- `Sample - Fortinet FortiEDR v2 - <version>`
(Init Macros / Fetch / Ingest), discovered by the Data Ingestion Wizard through
its `dataingestion`/`fetch`/`ingest`/`create` tags. The Fetch step's window
read is count-verified and never paged: on FortiEDR 7.x, a windowed
`list-events` request carrying `pageNumber` answers `200` with an empty page,
so the connector asks `count-events` first, sizes one request to the count,
and fails loudly rather than reading part of a window (see Ingest Events in the
release notes). The run-level safety cap (Maximum Events Per Run) defaults to
10 -- a lab-safe ceiling; raise it to fit real pull volume.

**The use cases** -- `Sample - Fortinet FortiEDR v2 Use Cases - <version>`, tagged
`usecase` and never offered as an ingestion configuration. Fourteen playbooks:

- **Triage to Isolation** -- approval-gated collector isolation on an alert,
  with the event refreshed from the console and the outcome commented on the
  alert.
- **Collect Evidence** -- the event's own binary as an appended appliance
  attachment.
- **Allow Event (Time-Limited)** and **Exception Expiry Sweep** -- governed
  exceptions whose expiry is encoded in the rule's own comment; the sweeper
  deletes only expired rules this framework created.
- **Exception Policy Review** -- read-only review of exception rules: fresh,
  expired and unmanaged.
- **Re-detection Digest** -- unhandled incidents ranked by detections still
  being absorbed, filed as one task.
- **IOC Retro-Hunt** -- one file hash in, one upserted alert per hit event.
- **Fleet Compliance Audit** -- collector fleet versus the available installers,
  with an approval-gated staging step.
- **Hunt to Verified Containment** -- a file-hash hunt across the estate;
  isolation only for Malicious or Critical hosts not already isolated, behind an
  approval, followed by a fleet re-check that confirms each host.
- **Blocklist IP Set Refresh** -- creates or updates a FortiEDR IP set, reads
  the addresses back to confirm, and optionally deletes the set.
- **The Containment Chain** (Lookup User in Directory, Block IP at FortiGate)
  -- the demo chain behind **Malicious Auto-Triage**, which starts it on every
  Malicious ingested alert. The optional legs fail soft: with no fortigate-firewall
  or activedirectory configuration on the appliance the run records the outcome
  as an alert comment and carries on.

The use cases need, on the appliance: the connector in its default
configuration, Custom Code Execution enabled and a default Code Snippet
configuration (the inline-Python steps). `scripts/install_to_fsr.py` ensures
both idempotently; the optional fortigate-firewall and activedirectory
configurations are only needed for the Containment Chain's legs.

Live proof for the use cases: `tests/live/sample_playbooks_e2e.py` deploys the
use-case playbooks with per-row pyfsr upserts (never a replace) and runs the
read-only and self-cleaning ones (Exception Policy Review, Blocklist IP Set
Refresh, Hunt to Verified Containment on a no-hit hash). Isolation is never run
live. `scripts/verify_use_cases.py` and `scripts/verify_containment.py` are the
wider per-playbook harnesses. All of them run under a pyfsr environment and
resolve their targets from `~/.pyfsr/instances.toml` and the local `.env.live`.
