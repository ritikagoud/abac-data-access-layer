# Secure Data Access Layer with Attribute-Based Access Control (ABAC)

A policy-driven data access layer for a multi-tenant analytics platform. **No role is hard-coded
anywhere**: access is decided by evaluating declarative policies over *subject*, *resource*,
*action* and *environment* attributes. Pure Python standard library, no dependencies.

```
 request ─► PEP (data_layer.py) ─► PIP (attributes.py) ─► PDP (pdp.py) ◄── policies.json
              │   enforces            gathers 4 attribute       │ PERMIT + obligations / DENY + reasons
              │   obligations         categories                ▼
              ├─► row filters, PII masking, row caps, small-group suppression ─► data (SQLite)
              └─► audit log (audit.py): hash-chained JSONL, one entry per request (permit, deny, error)
```

## Run it
```bash
python -m unittest discover -s tests -v            # 29 tests
python -m abac demo                                # 18 scripted scenarios, expected-vs-actual, audit summary
python -m abac query --user alice --table customers --explain
python -m abac query --user carol --table orders --action aggregate --group-by region --metric amount
python -m abac audit --tail 10 [--user bob] [--decision DENY]
python -m abac audit --verify                      # tamper check on the audit chain
python -m abac report | personas | policies
```
(The demo resets the default `audit_log.jsonl`; pass `--audit-log other.jsonl` to keep a log.)

## ABAC model
| Category | Attributes (examples) | Source |
|---|---|---|
| Subject | `user_type`, `tenant_id`, `department`, `clearance_level`, `privacy_trained`, `cross_tenant_access`, `account_status` | `config/users.json` |
| Resource | `sensitivity_level`, `contains_pii`, `allowed_departments`, requested `tenant_id`; per-column classification (`pii`) | `config/catalog.json` |
| Action | `read`, `export`, `aggregate` | request |
| Environment | `mfa_verified`, `device_trusted`, `network` (corporate/external), `hour`, `weekday` | request context + `corporate_networks` setting |

Callers pass only *who, what, where*; attributes are looked up by the PIP, so a caller cannot claim a clearance.

**Policy language** (`config/policies.json`): conditions are trees of `all` / `any` / `not` over leaf tests
`{"attr", "op", "value" | "ref"}` (`ref` compares two attributes, e.g. `subject.clearance_level >= resource.sensitivity_level`).
Common blocks are defined once as named `conditions` and reused with `{"use": ...}`.
Permit policies carry **obligations**: `row_filters`, `mask_classifications`, `row_limit`, `min_group_size`.

## Decision logic (PDP)
1. **Deny-overrides**: any matching deny policy wins.
2. **Default deny**: no matching permit means DENY.
3. **Fail closed**: a deny rule whose attribute is missing (e.g. unknown user) evaluates to *indeterminate* and counts as a deny. Three-valued logic (true/false/indeterminate) is unit-tested.
4. **Obligations merge to the most restrictive** (filters ANDed, masks unioned, smallest row cap, largest group size). An unresolvable obligation denies.
5. Policies are indexed by action, so a request only evaluates relevant rules.

## Personas (all verified in `demo` and tests)
| User | Key attributes | Outcome highlights |
|---|---|---|
| **alice** analyst | internal, acme, analytics, clearance 1 | reads own-tenant orders; customers with PII masked; denied financials and other tenants; export only on managed device + corporate network |
| **bob** privacy officer | internal, privacy-trained, clearance 2 | PII unmasked **only** on corporate network + MFA; masked from home; denied without MFA |
| **carol** external partner | external, globex | raw read/export denied; aggregates only, groups under 3 rows suppressed |
| **dave** finance controller | finance, clearance 3 | restricted financials only Mon–Fri 08–18 UTC |
| **eve** suspended contractor | account_status suspended | denied everywhere |
| **frank** platform auditor | `cross_tenant_access` | the only exception to tenant isolation, expressed as an attribute, not a role |

## Auditing
Every request writes one JSON line: audit id, timestamp, request id, subject attributes snapshot, resource and
environment attributes, decision, human-readable reasons, matched policies, per-policy evaluation results
(true/false/indeterminate), obligations applied, outcome (rows, masked columns, suppressed groups, errors),
policy-file version hash, latency. Entries are chained with SHA-256 (`prev_hash` → `hash`), so edits or deletions
are detectable via `audit --verify`.

## Security notes
* Column and table identifiers are whitelisted against the catalog; all values are bound parameters (injection test included).
* Authorisation happens before schema validation, so unauthorised callers cannot probe column names.
* Aggregates cannot group/measure PII columns; small groups are suppressed to limit re-identification.
* Limits: sample data is SQLite; business hours use UTC; the audit chain is tamper-*evident*, not tamper-proof (ship entries to WORM storage in production).

## Layout
```
abac/  attributes.py (PIP)  policy.py (model + evaluator)  pdp.py (decisions)  data_layer.py (PEP)
       audit.py  seed.py  app.py (wiring)  cli.py (console dashboard)
config/  policies.json  users.json  catalog.json
tests/   test_abac.py
```
