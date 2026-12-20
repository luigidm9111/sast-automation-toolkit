"""GitLab REST API v4 adapter and dry-run adapter.

Uses GitLab REST API v4 endpoints (see README for public docs):
- GET  /api/v4/projects
- GET  /api/v4/projects/:id
- GET  /api/v4/projects/:id/pipelines
- GET  /api/v4/projects/:id/pipelines/:pipeline_id
- POST /api/v4/projects/:id/pipeline
- GET  /api/v4/projects/:id/pipelines/:pipeline_id/jobs
- GET  /api/v4/projects/:id/repository/files/:file_path
- POST /api/v4/projects/:id/repository/branches
- PUT/POST /api/v4/projects/:id/repository/files/:file_path
- GET  /api/v4/projects/:id/merge_requests
- POST /api/v4/projects/:id/merge_requests

Authentication: PRIVATE-TOKEN header sourced from GITLAB_TOKEN env var (never logged).
"""
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request


class GitLabError(RuntimeError):
    pass


class GitLabAdapter:
    def __init__(self, base_url=None, token=None, transport=None, per_page=100):
        self.base_url = (base_url or os.environ.get("GITLAB_URL") or "https://gitlab.com").rstrip("/")
        self.token = token if token is not None else os.environ.get("GITLAB_TOKEN", "")
        self.transport = transport or self._urllib_transport
        self.per_page = per_page

    @classmethod
    def from_env(cls):
        return cls()

    @staticmethod
    def _urllib_transport(method, url, headers, body):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                return r.status, hdrs, r.read()
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            return e.code, hdrs, b""

    def _call_transport(self, method, url, headers, body):
        res = self.transport(method, url, headers, body)
        if len(res) == 2:
            st, data = res
            return st, {}, data
        st, hdrs, data = res
        return st, {k.lower(): v for k, v in (hdrs or {}).items()}, data

    def _req(self, method, path, body=None, allow_404=False):
        if not self.token:
            raise GitLabError("set GITLAB_TOKEN environment variable")
        headers = {"PRIVATE-TOKEN": self.token, "Accept": "application/json"}
        raw_body = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw_body = json.dumps(body).encode("utf-8")
        st, hdrs, data = self._call_transport(method, self.base_url + "/api/v4" + path, headers, raw_body)
        if allow_404 and st == 404:
            return None, hdrs
        if st >= 300:
            raise GitLabError("%s /api/v4%s -> HTTP %s" % (method, path.split("?")[0], st))
        return (json.loads(data) if data else {}), hdrs

    def _paginate(self, path, params=None, max_pages=100):
        out, page = [], 1
        while page <= max_pages:
            q = dict(params or {})
            q.setdefault("per_page", self.per_page)
            q["page"] = page
            qs = urllib.parse.urlencode(q)
            sep = "&" if "?" in path else "?"
            items, hdrs = self._req("GET", f"{path}{sep}{qs}")
            if not isinstance(items, list):
                break
            out.extend(items)
            nxt = hdrs.get("x-next-page", "")
            if nxt and str(nxt).isdigit() and int(nxt) > page:
                page = int(nxt)
            elif len(items) < q["per_page"] or not hdrs.get("x-next-page"):
                break
            else:
                page += 1
        return out

    @staticmethod
    def _proj_ref(project_id):
        return urllib.parse.quote(str(project_id), safe="")

    def list_projects(self, membership=True, search=None, archived=False):
        params = {"membership": str(membership).lower(), "archived": str(archived).lower()}
        if search:
            params["search"] = search
        return self._paginate("/projects", params)

    def get_project(self, project_id):
        data, _ = self._req("GET", f"/projects/{self._proj_ref(project_id)}")
        return data

    def list_pipelines(self, project_id, ref=None, status=None, per_page=20):
        params = {"per_page": per_page, "order_by": "id", "sort": "desc"}
        if ref:
            params["ref"] = ref
        if status:
            params["status"] = status
        qs = urllib.parse.urlencode(params)
        data, _ = self._req("GET", f"/projects/{self._proj_ref(project_id)}/pipelines?{qs}")
        return data if isinstance(data, list) else []

    def get_pipeline(self, project_id, pipeline_id):
        data, _ = self._req("GET", f"/projects/{self._proj_ref(project_id)}/pipelines/{int(pipeline_id)}")
        return data

    def list_pipeline_jobs(self, project_id, pipeline_id):
        return self._paginate(f"/projects/{self._proj_ref(project_id)}/pipelines/{int(pipeline_id)}/jobs")

    def get_file(self, project_id, file_path, ref="HEAD"):
        enc_file = urllib.parse.quote(file_path, safe="")
        qs = urllib.parse.urlencode({"ref": ref})
        data, _ = self._req("GET", f"/projects/{self._proj_ref(project_id)}/repository/files/{enc_file}?{qs}",
                            allow_404=True)
        if data is None:
            return None
        content = data.get("content", "")
        if data.get("encoding") == "base64":
            return base64.b64decode(content).decode("utf-8", errors="replace")
        return content

    def create_branch(self, project_id, branch, ref):
        data, _ = self._req("POST", f"/projects/{self._proj_ref(project_id)}/repository/branches",
                            {"branch": branch, "ref": ref})
        return data

    def upsert_file(self, project_id, file_path, branch, content, commit_message, create=False):
        enc_file = urllib.parse.quote(file_path, safe="")
        method = "POST" if create else "PUT"
        data, _ = self._req(method, f"/projects/{self._proj_ref(project_id)}/repository/files/{enc_file}",
                            {"branch": branch, "content": content, "commit_message": commit_message})
        return data

    def list_merge_requests(self, project_id, state="opened"):
        qs = urllib.parse.urlencode({"state": state})
        data, _ = self._req("GET", f"/projects/{self._proj_ref(project_id)}/merge_requests?{qs}")
        return data if isinstance(data, list) else []

    def create_merge_request(self, project_id, source_branch, target_branch, title, description=""):
        data, _ = self._req("POST", f"/projects/{self._proj_ref(project_id)}/merge_requests", {
            "source_branch": source_branch, "target_branch": target_branch,
            "title": title, "description": description,
        })
        return data

    def trigger_pipeline(self, project_id, ref, variables=None):
        body = {"ref": ref}
        if variables:
            body["variables"] = [{"key": str(k), "value": str(v)} for k, v in variables.items()]
        data, _ = self._req("POST", f"/projects/{self._proj_ref(project_id)}/pipeline", body)
        return data


class DryRunGitLabAdapter:
    """Fixture-backed GitLab adapter that logs calls without touching the network."""

    def __init__(self, fixture=None, log=None):
        self.fixture = fixture or {}
        self.log = log if log is not None else []

    def _l(self, msg): self.log.append(msg)

    def list_projects(self, membership=True, search=None, archived=False):
        self._l("GET /api/v4/projects")
        projs = list(self.fixture.get("projects", []))
        if search:
            s = search.lower()
            projs = [p for p in projs if s in p.get("name", "").lower()
                     or s in p.get("path_with_namespace", "").lower()]
        return projs

    def get_project(self, project_id):
        self._l(f"GET /api/v4/projects/{project_id}")
        for p in self.fixture.get("projects", []):
            if str(p.get("id")) == str(project_id) or p.get("path_with_namespace") == str(project_id):
                return p
        return {"id": project_id, "name": str(project_id), "default_branch": "main"}

    def list_pipelines(self, project_id, ref=None, status=None, per_page=20):
        self._l(f"GET /api/v4/projects/{project_id}/pipelines")
        pips = list(self.fixture.get("pipelines", {}).get(str(project_id), []))
        if ref:
            pips = [p for p in pips if p.get("ref") == ref]
        if status:
            pips = [p for p in pips if p.get("status") == status]
        return pips[:per_page]

    def get_pipeline(self, project_id, pipeline_id):
        self._l(f"GET /api/v4/projects/{project_id}/pipelines/{pipeline_id}")
        for p in self.fixture.get("pipelines", {}).get(str(project_id), []):
            if str(p.get("id")) == str(pipeline_id):
                return p
        return {}

    def list_pipeline_jobs(self, project_id, pipeline_id):
        self._l(f"GET /api/v4/projects/{project_id}/pipelines/{pipeline_id}/jobs")
        return list(self.fixture.get("jobs", {}).get(str(pipeline_id), []))

    def get_file(self, project_id, file_path, ref="HEAD"):
        self._l(f"GET /api/v4/projects/{project_id}/repository/files/{file_path}?ref={ref}")
        return self.fixture.get("files", {}).get(str(project_id), {}).get(file_path)

    def create_branch(self, project_id, branch, ref):
        self._l(f"POST /api/v4/projects/{project_id}/repository/branches branch={branch} ref={ref}")
        return {"name": branch}

    def upsert_file(self, project_id, file_path, branch, content, commit_message, create=False):
        verb = "POST" if create else "PUT"
        self._l(f"{verb} /api/v4/projects/{project_id}/repository/files/{file_path} branch={branch}")
        return {"file_path": file_path, "branch": branch}

    def list_merge_requests(self, project_id, state="opened"):
        self._l(f"GET /api/v4/projects/{project_id}/merge_requests?state={state}")
        return list(self.fixture.get("merge_requests", {}).get(str(project_id), []))

    def create_merge_request(self, project_id, source_branch, target_branch, title, description=""):
        self._l(f"POST /api/v4/projects/{project_id}/merge_requests {source_branch}->{target_branch} title={title}")
        return {"iid": 999, "web_url": "https://gitlab.example.invalid/mr/999", "title": title}

    def trigger_pipeline(self, project_id, ref, variables=None):
        self._l(f"POST /api/v4/projects/{project_id}/pipeline ref={ref} variables={variables or {}}")
        return {"id": 99901, "ref": ref, "status": "created", "web_url": "https://gitlab.example.invalid/pipelines/99901"}
