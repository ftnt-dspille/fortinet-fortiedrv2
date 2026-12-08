"""Offline tests for the operational use-case collection: the compiled
playbooks.json contract -- its collection sits beside the ingestion chain,
is never offered as an ingestion configuration, and every step is portable
(default-config sentinel, appliance-neutral task fields) -- plus the hygiene
gates on the tracked sources (no tenant identity, no box names).
"""
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PLAYBOOKS = json.loads((REPO / 'playbooks' / 'playbooks.json').read_text())
INFO = json.loads((REPO / 'info.json').read_text())
VERSION = INFO['version']


# --------------------------------------------------------------------------- use-case contract

def _use_cases():
    """The one collection this repo ships: operational use cases, no ingestion surface."""
    return next(c for c in PLAYBOOKS['data'] if c['name'].endswith('Use Cases - ' + VERSION))


def _uc_flow(name):
    return next(w for w in _use_cases()['workflows'] if w['name'] == name)


def _uc_step(workflow, step):
    return next(s for s in _uc_flow(workflow)['steps'] if s['name'] == step)


def test_use_cases_collection_ships_beside_the_chain_and_is_never_wizard_visible():
    assert len(PLAYBOOKS['data']) == 2
    use_cases = _use_cases()
    assert use_cases['name'].endswith(VERSION)
    # The wizard discovers its chain by these tags; a use-case collection
    # carrying any of them would be offered as an ingestion configuration.
    assert 'dataingestion' not in use_cases['recordTags'], use_cases['recordTags']
    assert {'fetch', 'ingest', 'create'} & set(use_cases['recordTags']) == set()
    assert use_cases['visible'] is True
    assert [w['name'] for w in use_cases['workflows']] == [
        'FortiEDR v2 > Triage to Isolation',
        'FortiEDR v2 > Collect Evidence',
        'FortiEDR v2 > Allow Event (Time-Limited)',
        'FortiEDR v2 > Exception Expiry Sweep',
        'FortiEDR v2 > Re-detection Digest',
        'FortiEDR v2 > IOC Retro-Hunt',
        'FortiEDR v2 > Fleet Compliance Audit',
        'FortiEDR v2 > Containment Chain',
        'FortiEDR v2 > Containment: Lookup User in Directory',
        'FortiEDR v2 > Containment: Block IP at FortiGate',
        'FortiEDR v2 > Malicious Auto-Triage',
        'FortiEDR v2 > Hunt to Verified Containment',
        'FortiEDR v2 > Blocklist IP Set Refresh',
        'FortiEDR v2 > Exception Policy Review',
    ]


def test_every_compiled_step_runs_against_the_default_configuration():
    # The portability contract: no step may ship carrying a per-appliance
    # configuration UUID. The compiler fills an empty config from the build
    # host's per-appliance catalog when one is warmed, so every connector and
    # code-snippet step must pin config: '' -- the FortiSOAR "use the default
    # configuration" sentinel -- or the first run on any other appliance
    # refuses the step with INTEGRATION-12 (live-caught on 8.0.1: the sweep's
    # snippet step). build.py refuses the build at compile time; this pins
    # the committed artifact itself.
    offenders = []
    for collection in PLAYBOOKS['data']:
        for wf in collection['workflows']:
            for st in wf['steps']:
                args = st.get('arguments')
                if not isinstance(args, dict):
                    continue
                if 'config' in args and args['config'] not in ('', None):
                    offenders.append((collection['name'], wf['name'],
                                      st.get('name'), args['config']))
    assert offenders == []


def test_triage_refreshes_the_event_and_gates_isolation_on_a_record_action():
    flow = _uc_flow('FortiEDR v2 > Triage to Isolation')
    start = flow['steps'][0]
    assert start['arguments']['resources'] == ['alerts']
    # a per-record action: singleRecordExecution, not the no-record mass action
    assert start['arguments']['singleRecordExecution'] is True
    assert start['arguments']['noRecordExecution'] is False
    # the refresh runs BEFORE any human decision, so the analyst sees current
    # severity and the collector device, not the ingested snapshot
    routes = {r['name'] for r in flow['routes']}
    assert 'Get Event -> Event Resolved' in routes
    assert 'Check Existing Exceptions -> Collect Evidence' in routes
    assert 'Collect Evidence -> Isolation Approval' in routes
    approval = _uc_step('FortiEDR v2 > Triage to Isolation', 'Isolation Approval')
    assert approval['arguments']['is_approval'] is True
    options = approval['arguments']['response_mapping']['options']
    assert [o['option'] for o in options] == ['Isolate Device', 'Skip Isolation']
    isolate = _uc_step('FortiEDR v2 > Triage to Isolation', 'Isolate Collector')
    assert (isolate['arguments']['operation'] == 'isolate_collector'
            and isolate['arguments']['params']['type'] == 'Name'
            and isolate['arguments']['params']['devices'] == '{{ vars.device }}')
    # both outcomes land on the alert as a comment carrying the operator's note:
    # approve and decline are indistinguishable as audit trails otherwise
    for step_name, fragment in (
        ('Isolation Audit', 'isolated collector {{ vars.device }}'),
        ('Declined', 'isolation of {{ vars.device }} declined'),
    ):
        content = _uc_step('FortiEDR v2 > Triage to Isolation', step_name)['arguments']['message']['content']
        assert 'Isolation_Approval.input.decision_note' in content
        assert fragment in content


def test_evidence_bag_addresses_the_events_own_binary():
    # the parent passes explicit ids; the record action falls back to the alert
    resolve = _uc_step('FortiEDR v2 > Collect Evidence', 'Resolve Inputs')
    rendered = resolve['arguments']['event_id']
    assert "vars.input.params.event_id" in rendered
    assert "vars.input.records[0].sourceId" in rendered
    # a memory pull needs processId/ranges the events API never exposes, so
    # the automated bag is the event's own process file
    bag = _uc_step('FortiEDR v2 > Collect Evidence', 'Bag Context')['arguments']
    assert 'processPath' in bag['bag_file_path']
    collect = _uc_step('FortiEDR v2 > Collect Evidence', 'Collect File')
    params = collect['arguments']['params']
    assert collect['arguments']['operation'] == 'get_event_file'
    assert params['retrieve_from'] == 'Disk'
    assert params['filePaths'] == '{{ vars.bag_file_path }}'
    assert collect['arguments']['ignore_errors'] is True, \
        'an offline collector kills the parent triage otherwise'
    link = _uc_step('FortiEDR v2 > Collect Evidence', 'Link Evidence')['arguments']
    assert "__link" in link['resource'], 'a plain fields-write would replace existing attachments'
    assert link['collection'] == '{{ vars.record_id }}'


def test_allow_event_encodes_the_expiry_in_the_rule_comment():
    compute = _uc_step('FortiEDR v2 > Allow Event (Time-Limited)', 'Compute Expiry')['arguments']
    assert compute['exception_comment'].startswith("fortiedrv2-managed expires={{ arrow.utcnow()")

    create = _uc_step('FortiEDR v2 > Allow Event (Time-Limited)', 'Create Exception')['arguments']
    assert create['operation'] == 'create_exception'
    assert create['params']['comment'] == '{{ vars.exception_comment }}'
    assert create['params']['allCollectorGroups'] == 'All Collector Groups'
    # a second allow over existing rules is how permanent exceptions multiply;
    # the existing-exceptions branch refuses before the form is ever shown
    routes = {r['name'] for r in _uc_flow('FortiEDR v2 > Allow Event (Time-Limited)')['routes']}
    assert 'Existing Exceptions -> Rule Exists Audit' in routes
    assert 'Existing Exceptions -> Expiry Form' in routes


def test_expiry_sweep_deletes_ids_only_and_never_foreign_rules():
    script = _uc_step('FortiEDR v2 > Exception Expiry Sweep', 'Find Expired')['arguments']['params']['python_function']
    # the marker prefix selects this framework's rules -- a hand-built console
    # rule must be counted, never deleted
    assert 'marker in c' in script
    assert "int(parsed) >= now_epoch" in script, 'rules still in their window are kept'
    # LIVE PIN, encoded as a pin: the delete endpoint's `comment` parameter is
    # a filter, not a note -- a delete carrying a comment deletes only rules
    # whose comment matches it, so an audit note there deletes NOTHING. The
    # delete therefore carries identifiers alone.
    params = _uc_step('FortiEDR v2 > Exception Expiry Sweep', 'Delete Expired')['arguments']['params']
    assert set(params) == {'exceptionIds'}
    assert params['exceptionIds'] == '{{ vars.steps.Find_Expired.data.code_output.expiredIdsCsv }}'
    # the delete never runs on an empty result
    routes = {r['name'] for r in _uc_flow('FortiEDR v2 > Exception Expiry Sweep')['routes']}
    assert 'Expired Found -> Delete Expired' in routes
    assert 'Expired Found -> Sweep Summary' in routes


def test_redetection_digest_ranks_long_runners_and_files_a_task():
    incidents = _uc_step('FortiEDR v2 > Re-detection Digest', 'Get Incidents')['arguments']['params']
    assert incidents['time_filter'] == 'Last30days'
    assert incidents['status_filter'] == 'Unhandled'
    assert incidents['type_filter'] == 'SecurityEvents'
    script = _uc_step('FortiEDR v2 > Re-detection Digest', 'Rank Incidents')['arguments']['params']['python_function']
    # integer-only crossing: booleans from tojson would be sandbox syntax errors
    assert "map(attribute='eventsNum')" in script
    # the isolated flag is a boolean: tojson renders `true`/`false`, which the Code
    # Snippet connector refuses ("Uses of ['false', 'False'] is restricted",
    # live-caught on 8.0.0), so it must cross as 0/1.
    assert "map(attribute='isolated') | map('int')" in script
    assert 'rows.sort(reverse=True)' in script
    task = _uc_step('FortiEDR v2 > Re-detection Digest', 'Digest Task')['arguments']['resource']
    # portability pin: task status/priority are picklist references the
    # appliance resolves by item IRI/uuid, never by label -- a bare label
    # dies with FSR_CH_0000001 even when it IS a real item on the box
    # (live-caught on 8.0.1 with status 'Open'), and the per-item IRIs are
    # appliance uuids this bundle never ships. Name + description only.
    assert set(task) == {'name', 'description'}
    assert task['description'] == '{{ vars.steps.Rank_Incidents.data.code_output.digest_html }}'


def test_task_steps_pin_only_portable_fields():
    # a ManualTask step parks the run awaiting a human task completion
    # (live-caught on 8.0.1); the file-and-finish semantics are the
    # insertion step the ingestion chain writes its alerts with.
    INSERT_DATA = '/api/3/workflow_step_types/2597053c-e718-44b4-8394-4d40fe26d357'
    for pb, step in (('FortiEDR v2 > Re-detection Digest', 'Digest Task'),
                     ('FortiEDR v2 > Fleet Compliance Audit', 'Compliance Task')):
        st = _uc_step(pb, step)
        res = st['arguments']['resource']
        assert set(res) == {'name', 'description'}, (pb, sorted(res))
        assert st['stepType'] == INSERT_DATA, (pb, st.get('stepType'))


def test_retrohunt_upserts_alerts_without_moving_detection_date():
    flow = _uc_flow('FortiEDR v2 > IOC Retro-Hunt')
    start = flow['steps'][0]
    assert [v['name'] for v in start['arguments']['inputVariables']] == ['file_hash']
    hunt = _uc_step('FortiEDR v2 > IOC Retro-Hunt', 'Hunt Hash')['arguments']
    assert hunt['params']['fileHashes'] == '{{ vars.input.params.file_hash }}'
    events = _uc_step('FortiEDR v2 > IOC Retro-Hunt', 'Create Hunt Alerts')['arguments']
    assert events['collection'] == '/api/3/upsert/alerts'
    assert events['for_each']['__bulk'] is True
    source = dict(events['resource'])
    bare = {k: v for k, v in source.items() if not k.startswith('__')}
    # THE history pin: a hunt run months later re-annotates the alert but
    # never rewrites the incident's recorded first detection
    assert 'alertDetectionDate' not in bare
    assert 'alertDetectionDate' not in source['__fieldsToUpdate']
    assert source['sourceId'] == '{{ vars.item.eventId }}'
    assert source['source'] == 'Fortinet FortiEDR'
    # the AlertType picklist rides the module's `type` field; an `alertType`
    # key is not in the alerts schema and the upsert silently drops it (the
    # same live-caught trap the ingest chain's Create Record fixed)
    assert 'alertType' not in bare
    assert bare['type'] == '{{ "AlertType" | picklist("Malware") }}'
    assert "'type'" in source['__fieldsToUpdate']
    assert 'alertType' not in source['__fieldsToUpdate']
    # the search answers event ids; the full rows come from one event-list
    # call with the ids joined, not a per-hit fetch
    fetch = _uc_step('FortiEDR v2 > IOC Retro-Hunt', 'Get Hunt Events')['arguments']['params']
    assert fetch['eventIds'] == "{{ vars.steps.Hunt_Hash.data[0].eventIds | join(',') }}"


def test_fleet_audit_compares_against_installers_and_gates_the_upgrade():
    fleet = _uc_step('FortiEDR v2 > Fleet Compliance Audit', 'Get Fleet')['arguments']
    assert 'organization' not in fleet.get('params', {}), \
        'blank organization defaults server-side to the configured organization'
    installers = _uc_step('FortiEDR v2 > Fleet Compliance Audit', 'Get Installers')['arguments']['params']
    assert installers == {'organization': ''}
    script = _uc_step('FortiEDR v2 > Fleet Compliance Audit', 'Audit Fleet')['arguments']['params']['python_function']
    assert 'availableCollectorInstallers' in script
    assert 'inst_ver[j] > latest[fam]' in script, 'component version comparison, string compare lies about 6.1.10 vs 6.1.9'
    # commerce lives behind an approval with an explicit target version
    routes = {r['name'] for r in _uc_flow('FortiEDR v2 > Fleet Compliance Audit')['routes']}
    assert 'Staging Offered -> Upgrade Approval' in routes
    assert 'Staging Offered -> Audit Summary' in routes
    mapped = _uc_step('FortiEDR v2 > Fleet Compliance Audit', 'Map Installer')['arguments']['update_versions']
    assert "allow_downgrade == 'True'" in mapped, \
        'the selection arrives as a string; the wire needs a real boolean'
    stage = _uc_step('FortiEDR v2 > Fleet Compliance Audit', 'Stage Upgrade')['arguments']['params']
    assert stage['updateVersions'] == '{{ vars.update_versions }}'


# --------------------------------------------------------------------------- transport / config



def test_malicious_auto_triage_fires_from_ingestion_and_reuses_the_chain():
    flow = _uc_flow('FortiEDR v2 > Malicious Auto-Triage')
    start = flow['steps'][0]
    fbt = start['arguments']['fieldbasedtrigger']
    # The platform-side gate: only an INSERT classified Malicious starts a
    # run; re-detections are upserts, not inserts, so no re-fire loop.
    flt = fbt['filters'][0]
    assert (flt['field'], flt['operator'], flt['value']) == ('sourceType', 'eq', 'Malicious')
    find = _uc_step('FortiEDR v2 > Malicious Auto-Triage', 'Find Incident')['arguments']
    assert find['operation'] == 'get_incidents'
    # BOTH enrichment checkboxes, the user's explicit pick: the triage reads
    # the fresh identity (latestEvent), not the static card.
    assert find['params']['include_events'] is True
    assert find['params']['include_process_detail'] is True
    assert find['params']['events_page_size'] == 100
    hand = _uc_step('FortiEDR v2 > Malicious Auto-Triage', 'Hand to Containment')['arguments']
    # The record rides to the child; the fire-and-forget keeps the triage run
    # from parking on the chain's manual approval.
    assert hand['pass_input_record'] is True
    assert hand['apply_async'] is True
    # Coherence, not a pinned uuid: the reference must resolve to the
    # Containment Chain workflow inside this same bundle.
    uid = hand['workflowReference'].rsplit('/', 1)[-1]
    names = {w['name'] for c in PLAYBOOKS['data'] for w in c['workflows']
             if uid in (str(w.get('uuid') or ''), str(w.get('id') or ''))}
    assert names == {'FortiEDR v2 > Containment Chain'}, names


# --------------------------------------------------------------------------- hygiene

def test_playbook_sources_carry_no_tenant_specifics():
    """The use-case playbooks were authored against a live demo tenant, and
    the tenant is the one thing that must not leak: no hostnames or device
    names, no event ids, no IP literals, no capture dates -- anything a
    reader could use to identify the tenant the samples were tested on.
    Server behaviors (parameter semantics, response shapes) are fine; the
    tenant's identity is not."""
    text = (REPO / 'playbooks' / 'use_cases.yaml').read_text() + json.dumps(_use_cases())
    forbidden = [
        # IP literals, except the RFC 5737 documentation ranges: placeholders by
        # construction (the Block IP leg's documentation-address fallback)
        r'\b(?!(?:192\.0\.2|198\.51\.100|203\.0\.113)\.)\d{1,3}(\.\d{1,3}){3}\b',
        r'\b(?:19|20)\d{2}-(?:0\d|1[0-2])-(?:[0-2]\d|3[01])\b',  # capture dates
        r'\b1[45]\d{5}\b',                      # 7-digit tenant event ids
        r'fortiedr\.com', r'\bPalm\b', r'The-Flame', r'jlocke',
    ]
    for pattern in forbidden:
        assert re.search(pattern, text) is None, pattern


def test_scripts_carry_no_box_name_or_address():
    """The live tooling resolves its target from files that stay local
    (~/.pyfsr/instances.toml, .env.live); the tracked sources themselves
    must not name the box. A lab pod alias slipped into a usage example
    once and shipped in a docstring -- this makes the check part of every
    suite run, not just review."""
    forbidden = [
        r'\b\d{1,3}(\.\d{1,3}){3}\b',          # IP literals
        r'\bsoar1\d\d\b',                       # lab pod-alias family
        r'\bfsr80\d?\b',                        # lab instance-alias family
    ]
    for path in sorted((REPO / 'scripts').glob('*.py')):
        text = path.read_text()
        for pattern in forbidden:
            assert re.search(pattern, text) is None, (path.name, pattern)
