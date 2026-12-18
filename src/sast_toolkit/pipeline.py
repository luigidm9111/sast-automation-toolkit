import time

from .adapter import SastError, TERMINAL


def run_scan(adapter, project, repo_url, branch, groups=(), poll=10.0, timeout=3600,
             sleep=time.sleep, log=print):
    """authenticate -> groups -> project -> scan -> poll -> results. `sleep` is injectable."""
    adapter.authenticate()
    gids = adapter.resolve_groups(list(groups)) if groups else []
    pid = adapter.ensure_project(project, gids)
    sid = adapter.start_scan(pid, repo_url, branch)
    log("scan %s started on project %s" % (sid, pid))
    waited = 0.0
    while True:
        status = adapter.scan_status(sid)
        if status.lower() in TERMINAL:
            break
        if waited >= timeout:
            raise SastError("scan %s still '%s' after %ss" % (sid, status, timeout))
        sleep(poll)
        waited += poll
    if status.lower() in ("failed", "canceled"):
        raise SastError("scan %s ended with status %s" % (sid, status))
    return {"project_id": pid, "scan_id": sid, "status": status, "results": adapter.get_results(sid)}
