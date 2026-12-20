"""Declarative Checkmarx One RBAC management: plan/diff (dry-run), idempotent apply, audit.

Operates strictly against Checkmarx One Access Management Phase 1 public REST endpoints:
- GET  /api/access-management/users
- GET  /api/access-management/groups
- GET  /api/access-management/clients
- GET  /api/access-management/entities-for
- POST /api/access-management/
- DELETE /api/access-management/
"""
import json
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

VALID_ENTITY_TYPES = {"user", "group", "client"}
VALID_RESOURCE_TYPES = {"tenant", "application", "project"}
HIGH_PRIVILEGE_ROLES = {"ast-admin", "iam-admin", "admin", "manage-access", "user-and-teams-manager"}
KNOWN_PREDEFINED_ROLES = {
    "ast-admin", "ast-scanner", "ast-viewer", "ast-risk-manager",
    "iam-admin", "manage-users", "manage-clients", "manage-groups",
    "view-projects", "create-project", "update-project", "delete-project",
    "view-scans", "create-scan", "update-access", "view-access",
}


def load_policy(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        if yaml is None:
            raise ValueError("PyYAML is required to parse YAML policies")
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("RBAC policy must be a mapping/object")
    return normalize_policy(data)


def normalize_policy(data):
    tenant = str(data.get("tenant", "")).strip()
    groups = [g["name"] if isinstance(g, dict) else str(g) for g in (data.get("groups") or [])]
    roles = [r["name"] if isinstance(r, dict) else str(r) for r in (data.get("roles") or [])]
    assignments = []
    for idx, item in enumerate(data.get("assignments") or []):
        et = str(item.get("entity_type", "")).lower().strip()
        rt = str(item.get("resource_type", "")).lower().strip()
        en = str(item.get("entity_name", "")).strip()
        rn = str(item.get("resource_name", "")).strip()
        er = sorted({str(r).strip() for r in (item.get("roles") or []) if str(r).strip()})
        if et not in VALID_ENTITY_TYPES:
            raise ValueError(f"assignment[{idx}]: invalid entity_type '{et}'")
        if rt not in VALID_RESOURCE_TYPES:
            raise ValueError(f"assignment[{idx}]: invalid resource_type '{rt}'")
        if not en or not rn:
            raise ValueError(f"assignment[{idx}]: entity_name and resource_name are required")
        assignments.append({
            "entity_type": et, "entity_name": en,
            "resource_type": rt, "resource_name": rn, "roles": er,
        })
    return {"tenant": tenant, "groups": groups, "roles": roles, "assignments": assignments}


def _index_entities(users, groups, clients):
    idx = {"user": {}, "group": {}, "client": {}}
    for u in users:
        uid = u.get("id")
        if u.get("username"):
            idx["user"][u["username"]] = {"id": uid, "name": u["username"], "enabled": u.get("enabled", True)}
        if u.get("email"):
            idx["user"][u["email"]] = {"id": uid, "name": u.get("username") or u["email"], "enabled": u.get("enabled", True)}
    for g in groups:
        gid = g.get("id")
        if g.get("name"):
            idx["group"][g["name"]] = {"id": gid, "name": g["name"]}
        if g.get("briefName"):
            idx["group"][g["briefName"]] = {"id": gid, "name": g.get("name") or g["briefName"]}
    for c in clients:
        cid = c.get("id")
        cname = c.get("clientId") or c.get("name")
        if cname:
            idx["client"][cname] = {"id": cid, "name": cname}
    return idx


def _index_resources(tenant, projects, applications):
    idx = {"tenant": {}, "project": {}, "application": {}}
    if tenant:
        idx["tenant"][tenant] = {"id": tenant, "name": tenant}
    for p in projects:
        if p.get("name"):
            idx["project"][p["name"]] = {"id": p["id"], "name": p["name"]}
    for a in applications:
        if a.get("name"):
            idx["application"][a["name"]] = {"id": a["id"], "name": a["name"]}
    return idx


def fetch_state(adapter, policy):
    users = adapter.list_users()
    groups = adapter.list_groups()
    clients = adapter.list_clients()
    projects = adapter.list_projects()
    applications = adapter.list_applications()

    entity_idx = _index_entities(users, groups, clients)
    resource_idx = _index_resources(policy.get("tenant"), projects, applications)

    target_resources = {}
    for a in policy.get("assignments", []):
        rt, rn = a["resource_type"], a["resource_name"]
        res_info = resource_idx.get(rt, {}).get(rn)
        if res_info:
            target_resources[(rt, res_info["id"])] = res_info["name"]

    current_assignments = []
    for (rt, rid), rname in sorted(target_resources.items()):
        for row in adapter.list_assignments(rid, resource_type=rt):
            roles = [r["name"] if isinstance(r, dict) else str(r) for r in (row.get("entityRoles") or [])]
            current_assignments.append({
                "entity_id": row.get("entityID", ""),
                "entity_type": str(row.get("entityType", "")).lower(),
                "entity_name": row.get("entityName", ""),
                "resource_id": row.get("resourceID", rid),
                "resource_type": str(row.get("resourceType", rt)).lower(),
                "resource_name": row.get("resourceName") or rname,
                "roles": sorted(set(roles)),
            })

    known_roles = set(KNOWN_PREDEFINED_ROLES) | set(policy.get("roles") or [])
    for u in users:
        known_roles.update(u.get("roles") or [])
    for a in current_assignments:
        known_roles.update(a.get("roles") or [])

    return {
        "users": users, "groups": groups, "clients": clients,
        "projects": projects, "applications": applications,
        "entity_index": entity_idx, "resource_index": resource_idx,
        "assignments": current_assignments, "known_roles": sorted(known_roles),
    }


def plan_rbac(policy, state, prune=False):
    entity_idx, resource_idx = state["entity_index"], state["resource_index"]
    known_roles = set(state.get("known_roles") or KNOWN_PREDEFINED_ROLES)

    warnings = []
    for g in policy.get("groups", []):
        if g not in entity_idx["group"]:
            warnings.append(f"declared group missing in tenant: {g}")

    current_by_key = {
        (a["entity_type"], a["entity_id"], a["resource_type"], a["resource_id"]): a
        for a in state.get("assignments", [])
    }

    desired_by_key, actions = {}, []
    for item in policy.get("assignments", []):
        et, en = item["entity_type"], item["entity_name"]
        rt, rn = item["resource_type"], item["resource_name"]
        ent = entity_idx.get(et, {}).get(en)
        res = resource_idx.get(rt, {}).get(rn)

        for r in item["roles"]:
            if r not in known_roles:
                warnings.append(f"role '{r}' not observed in tenant predefined/discovered roles")

        if not ent:
            warnings.append(f"unresolved entity {et}:{en}")
            continue
        if not res:
            warnings.append(f"unresolved resource {rt}:{rn}")
            continue

        key = (et, ent["id"], rt, res["id"])
        desired_roles = sorted(set(item["roles"]))
        desired_by_key[key] = item
        cur = current_by_key.get(key)

        if cur is None:
            actions.append({
                "action": "create", "entity_type": et, "entity_id": ent["id"], "entity_name": en,
                "resource_type": rt, "resource_id": res["id"], "resource_name": rn,
                "desired_roles": desired_roles, "current_roles": [],
                "added_roles": desired_roles, "removed_roles": [],
            })
        elif sorted(cur["roles"]) != desired_roles:
            cur_set, des_set = set(cur["roles"]), set(desired_roles)
            actions.append({
                "action": "update", "entity_type": et, "entity_id": ent["id"], "entity_name": en,
                "resource_type": rt, "resource_id": res["id"], "resource_name": rn,
                "desired_roles": desired_roles, "current_roles": cur["roles"],
                "added_roles": sorted(des_set - cur_set), "removed_roles": sorted(cur_set - des_set),
            })
        else:
            actions.append({
                "action": "noop", "entity_type": et, "entity_id": ent["id"], "entity_name": en,
                "resource_type": rt, "resource_id": res["id"], "resource_name": rn,
                "desired_roles": desired_roles, "current_roles": cur["roles"],
                "added_roles": [], "removed_roles": [],
            })

    unmanaged = []
    for key, cur in sorted(current_by_key.items()):
        if key not in desired_by_key:
            entry = {
                "action": "delete" if prune else "unmanaged",
                "entity_type": cur["entity_type"], "entity_id": cur["entity_id"],
                "entity_name": cur["entity_name"] or cur["entity_id"],
                "resource_type": cur["resource_type"], "resource_id": cur["resource_id"],
                "resource_name": cur["resource_name"] or cur["resource_id"],
                "desired_roles": [], "current_roles": cur["roles"],
                "added_roles": [], "removed_roles": cur["roles"] if prune else [],
            }
            (actions if prune else unmanaged).append(entry)

    counts = {
        "create": sum(1 for a in actions if a["action"] == "create"),
        "update": sum(1 for a in actions if a["action"] == "update"),
        "delete": sum(1 for a in actions if a["action"] == "delete"),
        "noop": sum(1 for a in actions if a["action"] == "noop"),
        "unmanaged": len(unmanaged),
    }
    return {
        "tenant": policy.get("tenant", ""), "prune": prune, "counts": counts,
        "actions": actions, "unmanaged": unmanaged, "warnings": warnings,
        "in_sync": counts["create"] == 0 and counts["update"] == 0 and counts["delete"] == 0 and not warnings,
    }


def apply_rbac(adapter, plan, dry_run=True):
    executed = []
    for act in plan["actions"]:
        kind = act["action"]
        if kind == "noop":
            continue
        if dry_run:
            if kind in ("update", "delete"):
                executed.append(
                    f"[dry-run] DELETE /api/access-management/?entity-id={act['entity_id']}&resource-id={act['resource_id']}"
                )
            if kind in ("create", "update"):
                executed.append(
                    f"[dry-run] POST /api/access-management/ {act['entity_type']}:{act['entity_name']} -> "
                    f"{act['resource_type']}:{act['resource_name']} roles={act['desired_roles']}"
                )
            continue
        if kind in ("update", "delete"):
            adapter.delete_assignment(act["entity_id"], act["resource_id"])
            executed.append(f"DELETE assignment {act['entity_name']} on {act['resource_name']}")
        if kind in ("create", "update"):
            adapter.create_assignment(
                act["entity_id"], act["entity_type"], act["resource_id"], act["resource_type"],
                act["desired_roles"], entity_name=act["entity_name"], resource_name=act["resource_name"],
            )
            executed.append(f"CREATE assignment {act['entity_name']} -> {act['resource_name']} roles={act['desired_roles']}")
    return {"dry_run": dry_run, "applied": not dry_run, "executed": executed, "counts": plan["counts"]}


def audit_rbac(policy, state):
    plan = plan_rbac(policy, state, prune=False)
    findings = [{"severity": "HIGH", "code": "UNRESOLVED_REFERENCE", "message": w} for w in plan["warnings"]]
    for a in plan["actions"]:
        if a["action"] == "create":
            findings.append({"severity": "MEDIUM", "code": "MISSING_ASSIGNMENT",
                             "message": f"Missing {a['entity_type']} '{a['entity_name']}' on {a['resource_type']} '{a['resource_name']}'"})
        elif a["action"] == "update":
            findings.append({"severity": "HIGH", "code": "ROLE_DRIFT",
                             "message": f"Role drift for {a['entity_type']} '{a['entity_name']}' on {a['resource_name']}: live={a['current_roles']} desired={a['desired_roles']}"})
    for u in plan["unmanaged"]:
        findings.append({"severity": "MEDIUM", "code": "UNMANAGED_ASSIGNMENT",
                         "message": f"Unmanaged assignment {u['entity_type']} '{u['entity_name']}' on {u['resource_name']} roles={u['current_roles']}"})

    disabled_users = {u.get("id") for u in state.get("users", []) if u.get("enabled") is False}
    for a in state.get("assignments", []):
        roles_l = {r.lower() for r in a.get("roles", [])}
        if a["entity_type"] == "user" and a["entity_id"] in disabled_users:
            findings.append({"severity": "CRITICAL", "code": "DISABLED_USER_WITH_ACCESS",
                             "message": f"Disabled user '{a['entity_name']}' still assigned to {a['resource_type']} '{a['resource_name']}'"})
        if a["resource_type"] == "tenant" and (roles_l & HIGH_PRIVILEGE_ROLES):
            findings.append({"severity": "HIGH", "code": "TENANT_WIDE_PRIVILEGE",
                             "message": f"High-privilege role {sorted(roles_l & HIGH_PRIVILEGE_ROLES)} granted at tenant level to {a['entity_type']} '{a['entity_name']}'"})
        if a["entity_type"] == "user":
            findings.append({"severity": "LOW", "code": "DIRECT_USER_ASSIGNMENT",
                             "message": f"Direct user assignment for '{a['entity_name']}' on '{a['resource_name']}' (prefer group-based RBAC)"})

    status = "FAIL" if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings) else ("WARN" if findings else "PASS")
    return {"tenant": policy.get("tenant", ""), "status": status, "in_sync": plan["in_sync"],
            "counts": plan["counts"], "findings": findings}


def plan_to_markdown(plan, execution=None):
    c = plan["counts"]
    mode = "DRY-RUN" if (not execution or execution.get("dry_run", True)) else "APPLIED"
    L = [
        f"# RBAC Plan{(' (' + plan['tenant'] + ')') if plan['tenant'] else ''}", "",
        f"Mode: **{mode}** · In sync: **{'YES' if plan['in_sync'] else 'NO'}**", "",
        f"- Create: **{c['create']}** · Update: **{c['update']}** · Delete: **{c['delete']}** · Noop: **{c['noop']}** · Unmanaged: **{c['unmanaged']}**", "",
        "| Action | Entity | Resource | Current Roles | Desired Roles |", "|---|---|---|---|---|",
    ]
    for a in plan["actions"] + plan["unmanaged"]:
        L.append(f"| {a['action'].upper()} | {a['entity_type']}:{a['entity_name']} | {a['resource_type']}:{a['resource_name']} | {', '.join(a['current_roles']) or '-'} | {', '.join(a['desired_roles']) or '-'} |")
    if plan["warnings"]:
        L += ["", "## Warnings", ""] + [f"- {w}" for w in plan["warnings"]]
    if execution and execution.get("executed"):
        L += ["", "## Execution Log", ""] + [f"- `{line}`" for line in execution["executed"]]
    return "\n".join(L) + "\n"


def audit_to_markdown(audit):
    L = [
        f"# RBAC Audit{(' (' + audit['tenant'] + ')') if audit['tenant'] else ''}", "",
        f"Audit status: **{audit['status']}** · Policy in sync: **{'YES' if audit['in_sync'] else 'NO'}**", "",
        "| Severity | Code | Detail |", "|---|---|---|",
    ]
    for f in audit["findings"]:
        L.append(f"| {f['severity']} | {f['code']} | {f['message']} |")
    if not audit["findings"]:
        L.append("| INFO | CLEAN | No drift or privilege issues detected |")
    return "\n".join(L) + "\n"
