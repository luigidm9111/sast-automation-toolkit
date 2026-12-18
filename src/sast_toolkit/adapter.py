"""SAST adapter interface, a Checkmarx One REST adapter and a dry-run adapter.

The Checkmarx One adapter only uses endpoints listed in the vendor's public API reference
(URLs in README): token endpoint (OpenID Connect), /api/projects, /api/scans, /api/results,
/api/reports, /api/access-management/groups. Response shapes are parsed tolerantly; confirm
them against your tenant before relying on them.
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
        if st == 401 and _retry:  # access tokens are short-lived: re-authenticate once
            self.token = None
            return self._req(method, path, body, raw, False)
        if st >= 300:
            raise SastError("%s %s -> HTTP %s" % (method, path.split("?")[0], st))
        if raw:
            return data
        return json.loads(data) if data else {}

    def resolve_groups(self, names):
        """Map group names to ids via the Access Management groups endpoint."""
        ids = []
        for n in names:
            res = self._req("GET", "/api/access-management/groups?search=" + urllib.parse.quote(n))
            groups = res if isinstance(res, list) else res.get("groups", [])
            match = [g for g in groups if g.get("name") == n]
            if not match:
                raise SastError("group not found: " + n)
            ids.append(match[0]["id"])
        return ids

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

    def scan_status(self, scan_id):
        return self._req("GET", "/api/scans/" + urllib.parse.quote(scan_id)).get("status", "")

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
    """Logs what would be called and answers with synthetic data (no network)."""

    def __init__(self, results=None, log=None):
        self.results, self.log = results or [], log if log is not None else []

    def _l(self, msg): self.log.append(msg)
    def authenticate(self): self._l("POST <iam>/auth/realms/<tenant>/protocol/openid-connect/token")
    def resolve_groups(self, names): self._l("GET /api/access-management/groups?search=" + ",".join(names)); return ["dry-group"] * len(names)
    def ensure_project(self, name, group_ids): self._l("GET/POST /api/projects name=%s groups=%s" % (name, group_ids)); return "dry-project"
    def start_scan(self, project_id, repo_url, branch): self._l("POST /api/scans project=%s branch=%s" % (project_id, branch)); return "dry-scan"
    def scan_status(self, scan_id): self._l("GET /api/scans/" + scan_id); return "Completed"
    def get_results(self, scan_id): self._l("GET /api/results?scan-id=" + scan_id); return self.results
    def export_report(self, scan_id, project_id, fmt="pdf"): self._l("POST /api/reports (%s)" % fmt); return b""
