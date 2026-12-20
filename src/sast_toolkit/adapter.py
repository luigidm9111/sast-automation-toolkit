"""SAST adapter interface, a Checkmarx One REST adapter and a dry-run adapter.

The Checkmarx One adapter only uses endpoints listed in the vendor's public API reference
(URLs in README): OpenID Connect token endpoint, /api/projects, /api/applications,
/api/scans, /api/scans-compare/sast/status, /api/results, /api/reports, and
/api/access-management/* (users, groups, clients, entities-for, assignments).
Response shapes are parsed tolerantly; confirm them against your tenant before relying on them.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

# region -> (API base, IAM base), as listed in the public API reference
REGIONS = {
    "us": ("https://ast.checkmarx.net", "https://iam.checkmarx.net"),
    "us2": ("https://us.ast.checkmarx.net", "https://us.iam.checkmarx.net"),
    "eu": ("https://eu.ast.checkmarx.net", "https://eu.iam.checkmarx.net"),
    "eu2": ("https://eu-2.ast.checkmarx.net", "https://eu-2.iam.checkmarx.net"),
    "deu": ("https://deu.ast.checkmarx.net", "https://deu.iam.checkmarx.net"),
    "anz": ("https://anz.ast.checkmarx.net", "https://anz.iam.checkmarx.net"),
    "ind": ("https://ind.ast.checkmarx.net", "https://ind.iam.checkmarx.net"),
    "sng": ("https://sng.ast.checkmarx.net", "https://sng.iam.checkmarx.net"),
    "mea": ("https://mea.ast.checkmarx.net", "https://mea.iam.checkmarx.net"),
}
TERMINAL = {"completed", "failed", "partial", "canceled"}


class SastError(RuntimeError):
    pass


class SastAdapter:
    def authenticate(self): raise NotImplementedError
    def resolve_groups(self, names): raise NotImplementedError
    def ensure_project(self, name, group_ids): raise NotImplementedError
    def start_scan(self, project_id, repo_url, branch): raise NotImplementedError
    def scan_status(self, scan_id): raise NotImplementedError
    def get_results(self, scan_id): raise NotImplementedError
    def export_report(self, scan_id, project_id, fmt="pdf"): raise NotImplementedError


class CheckmarxOneAdapter(SastAdapter):
    def __init__(self, region="eu", tenant=None, api_key=None, client_id=None, client_secret=None,
                 transport=None, page_size=100):
        if region not in REGIONS:
            raise SastError("unknown region: " + str(region))
        self.api, self.iam = REGIONS[region]
        self.tenant = tenant or os.environ.get("CX_TENANT", "")
        self.api_key = api_key or os.environ.get("CX_API_KEY", "")
        self.client_id = client_id or os.environ.get("CX_CLIENT_ID", "")
        self.client_secret = client_secret or os.environ.get("CX_CLIENT_SECRET", "")
        self.transport = transport or self._urllib_transport
        self.page_size = page_size
        self.token = None

    @classmethod
    def from_env(cls):
        return cls(region=os.environ.get("CX_REGION", "eu"))

    @staticmethod
    def _urllib_transport(method, url, headers, body):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, b""

    def authenticate(self):
        """POST form to the OpenID Connect token endpoint: API key (refresh_token grant,
        client_id=ast-app) or OAuth2 client credentials."""
        if self.api_key:
            form = {"grant_type": "refresh_token", "client_id": "ast-app", "refresh_token": self.api_key}
        elif self.client_id and self.client_secret:
            form = {"grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret}
        else:
            raise SastError("set CX_API_KEY or CX_CLIENT_ID/CX_CLIENT_SECRET")
        url = "%s/auth/realms/%s/protocol/openid-connect/token" % (self.iam, urllib.parse.quote(self.tenant))
        st, raw = self.transport("POST", url, {"Content-Type": "application/x-www-form-urlencoded",
                                               "Accept": "application/json"},
                                 urllib.parse.urlencode(form).encode())
        if st != 200:
            raise SastError("authentication failed: HTTP %s" % st)
        self.token = json.loads(raw)["access_token"]

    def _req(self, method, path, body=None, raw=False, _retry=True):
        if not self.token:
            self.authenticate()
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json; version=1.0",
                   "Content-Type": "application/json; version=1.0"}
        st, data = self.transport(method, self.api + path,
                                  headers, json.dumps(body).encode() if body is not None else None)
        if st == 401 and _retry:
            self.token = None
            return self._req(method, path, body, raw, False)
        if st >= 300:
            raise SastError("%s %s -> HTTP %s" % (method, path.split("?")[0], st))
        if raw:
            return data
        return json.loads(data) if data else {}

    def _paginate_offset(self, base_path, items_key=None, page_indexed=False, extra_params=None):
        out, offset = [], 0
        while True:
            params = dict(extra_params or {})
            params["limit"] = self.page_size
            params["offset"] = offset
            qs = urllib.parse.urlencode(params)
            sep = "&" if "?" in base_path else "?"
            res = self._req("GET", f"{base_path}{sep}{qs}")
            if isinstance(res, list):
                page, total = res, None
            else:
                page = res.get(items_key, []) if items_key else []
                total = res.get("totalCount")
            out.extend(page)
            if not page or len(page) < self.page_size:
                break
            if total is not None and len(out) >= total:
                break
            offset += 1 if page_indexed else len(page)
        return out

    def list_users(self, search=None):
        params = {"search": search} if search else None
        return self._paginate_offset("/api/access-management/users", page_indexed=True, extra_params=params)

    def list_groups(self, search=None):
        params = {"search": search} if search else None
        return self._paginate_offset("/api/access-management/groups", page_indexed=True, extra_params=params)

    def list_clients(self, empty_assignments=None):
        path = "/api/access-management/clients"
        if empty_assignments is not None:
            path += "?" + urllib.parse.urlencode({"empty-assignments": str(empty_assignments).lower()})
        res = self._req("GET", path)
        return res if isinstance(res, list) else res.get("clients", [])

    def list_assignments(self, resource_id, resource_type="project", entity_types=None):
        params = {"resource-id": resource_id, "resource-type": resource_type}
        if entity_types:
            params["entity-types"] = ",".join(entity_types) if isinstance(entity_types, (list, tuple)) else entity_types
        res = self._req("GET", "/api/access-management/entities-for?" + urllib.parse.urlencode(params))
        return res if isinstance(res, list) else res.get("assignments", [])

    def create_assignment(self, entity_id, entity_type, resource_id, resource_type, entity_roles,
                          entity_name="", resource_name=""):
        payload = {"entityID": entity_id, "entityType": entity_type, "resourceID": resource_id,
                   "resourceType": resource_type, "entityRoles": list(entity_roles)}
        if entity_name:
            payload["entityName"] = entity_name
        if resource_name:
            payload["resourceName"] = resource_name
        return self._req("POST", "/api/access-management/", payload)

    def delete_assignment(self, entity_id, resource_id):
        qs = urllib.parse.urlencode({"entity-id": entity_id, "resource-id": resource_id})
        return self._req("DELETE", "/api/access-management/?" + qs)

    def resolve_groups(self, names):
        """Map group names to ids via the Access Management groups endpoint."""
        ids = []
        for n in names:
            res = self._req("GET", "/api/access-management/groups?search=" + urllib.parse.quote(n))
            groups = res if isinstance(res, list) else res.get("groups", [])
            match = [g for g in groups if g.get("name") == n or g.get("briefName") == n]
            if not match:
                raise SastError("group not found: " + n)
            ids.append(match[0]["id"])
        return ids

    def list_projects(self, name=None):
        params = {"names": name} if name else None
        return self._paginate_offset("/api/projects", items_key="projects", extra_params=params)

    def list_applications(self, name=None):
        params = {"name": name} if name else None
        return self._paginate_offset("/api/applications", items_key="applications", extra_params=params)

    def ensure_project(self, name, group_ids):
        res = self._req("GET", "/api/projects?names=" + urllib.parse.quote(name))
        for p in res.get("projects", []):
            if p.get("name") == name:
                return p["id"]
        return self._req("POST", "/api/projects", {"name": name, "groups": list(group_ids)})["id"]

    def start_scan(self, project_id, repo_url, branch):
        body = {"type": "git", "handler": {"repoUrl": repo_url, "branch": branch},
                "project": {"id": project_id}, "config": [{"type": "sast", "value": {}}]}
        return self._req("POST", "/api/scans", body)["id"]

    def list_scans(self, project_id=None, branch=None, limit=20):
        params = {"limit": limit, "offset": 0}
        if project_id:
            params["project-id"] = project_id
        if branch:
            params["branch"] = branch
        res = self._req("GET", "/api/scans?" + urllib.parse.urlencode(params))
        return res if isinstance(res, list) else res.get("scans", [])

    def scan_status(self, scan_id):
        return self._req("GET", "/api/scans/" + urllib.parse.quote(scan_id)).get("status", "")

    def compare_scans_summary(self, base_scan_id, scan_id):
        qs = urllib.parse.urlencode({"base-scan-id": base_scan_id, "scan-id": scan_id})
        return self._req("GET", "/api/scans-compare/sast/status?" + qs)

    def get_results(self, scan_id):
        out, offset = [], 0
        while True:
            res = self._req("GET", "/api/results?scan-id=%s&limit=%d&offset=%d"
                            % (urllib.parse.quote(scan_id), self.page_size, offset))
            page = res.get("results", [])
            out += page
            offset += len(page)
            if not page or offset >= res.get("totalCount", offset):
                return out

    def export_report(self, scan_id, project_id, fmt="pdf", poll=2.0, timeout=300, sleep=time.sleep):
        """Create a report, poll its status, return the raw bytes."""
        rid = self._req("POST", "/api/reports", {
            "reportName": "scan-report", "reportType": "ui", "fileFormat": fmt,
            "data": {"scanId": scan_id, "projectId": project_id}})["reportId"]
        waited = 0.0
        while True:
            st = self._req("GET", "/api/reports/%s/status" % rid).get("status", "").lower()
            if st == "completed":
                return self._req("GET", "/api/reports/" + rid, raw=True)
            if st == "failed" or waited >= timeout:
                raise SastError("report %s: %s" % (rid, st or "timeout"))
            sleep(poll)
            waited += poll


class DryRunAdapter(SastAdapter):
    """Logs what would be called and answers with synthetic/fixture data (no network)."""

    def __init__(self, results=None, log=None, fixture=None):
        self.results = results or []
        self.log = log if log is not None else []
        self.fixture = fixture or {}

    def _l(self, msg): self.log.append(msg)
    def authenticate(self): self._l("POST <iam>/auth/realms/<tenant>/protocol/openid-connect/token")

    def resolve_groups(self, names):
        self._l("GET /api/access-management/groups?search=" + ",".join(names))
        groups = self.fixture.get("groups", [])
        if groups:
            by_name = {g.get("name"): g["id"] for g in groups}
            by_brief = {g.get("briefName"): g["id"] for g in groups if g.get("briefName")}
            return [by_name.get(n) or by_brief.get(n) or ("dry-group-" + n) for n in names]
        return ["dry-group"] * len(names)

    def list_users(self, search=None):
        self._l("GET /api/access-management/users")
        users = list(self.fixture.get("users", []))
        if search:
            s = search.lower()
            users = [u for u in users if s in u.get("username", "").lower() or s in u.get("email", "").lower()]
        return users

    def list_groups(self, search=None):
        self._l("GET /api/access-management/groups")
        groups = list(self.fixture.get("groups", []))
        if search:
            s = search.lower()
            groups = [g for g in groups if s in g.get("name", "").lower() or s in g.get("briefName", "").lower()]
        return groups

    def list_clients(self, empty_assignments=None):
        self._l("GET /api/access-management/clients")
        return list(self.fixture.get("clients", []))

    def list_projects(self, name=None):
        self._l("GET /api/projects" + (f"?names={name}" if name else ""))
        projs = list(self.fixture.get("projects", []))
        return [p for p in projs if p.get("name") == name] if name else projs

    def list_applications(self, name=None):
        self._l("GET /api/applications" + (f"?name={name}" if name else ""))
        apps = list(self.fixture.get("applications", []))
        return [a for a in apps if a.get("name") == name] if name else apps

    def list_assignments(self, resource_id, resource_type="project", entity_types=None):
        self._l(f"GET /api/access-management/entities-for?resource-id={resource_id}&resource-type={resource_type}")
        return [a for a in self.fixture.get("assignments", [])
                if a.get("resourceID") == resource_id and a.get("resourceType") == resource_type]

    def create_assignment(self, entity_id, entity_type, resource_id, resource_type, entity_roles,
                          entity_name="", resource_name=""):
        self._l(f"POST /api/access-management/ entity={entity_type}:{entity_id} resource={resource_type}:{resource_id} roles={list(entity_roles)}")
        return {"entityID": entity_id, "entityType": entity_type, "resourceID": resource_id,
                "resourceType": resource_type, "entityRoles": list(entity_roles)}

    def delete_assignment(self, entity_id, resource_id):
        self._l(f"DELETE /api/access-management/?entity-id={entity_id}&resource-id={resource_id}")
        return {}

    def ensure_project(self, name, group_ids):
        self._l("GET/POST /api/projects name=%s groups=%s" % (name, group_ids))
        for p in self.fixture.get("projects", []):
            if p.get("name") == name:
                return p["id"]
        return "dry-project"

    def start_scan(self, project_id, repo_url, branch):
        self._l("POST /api/scans project=%s branch=%s" % (project_id, branch))
        return "dry-scan"

    def list_scans(self, project_id=None, branch=None, limit=20):
        self._l("GET /api/scans" + (f"?project-id={project_id}" if project_id else ""))
        scans = list(self.fixture.get("scans", []))
        if project_id:
            scans = [s for s in scans if s.get("projectId") == project_id]
        if branch:
            scans = [s for s in scans if s.get("branch") == branch]
        return scans[:limit]

    def scan_status(self, scan_id): self._l("GET /api/scans/" + scan_id); return "Completed"

    def get_results(self, scan_id):
        self._l("GET /api/results?scan-id=" + scan_id)
        by_scan = self.fixture.get("results_by_scan", {})
        return list(by_scan[scan_id]) if scan_id in by_scan else self.results

    def export_report(self, scan_id, project_id, fmt="pdf"):
        self._l("POST /api/reports (%s)" % fmt)
        return b""
