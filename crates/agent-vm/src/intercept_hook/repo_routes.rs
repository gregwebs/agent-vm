//! Which `/repos/{owner}/{repo}` REST routes an approved repository may use.
//!
//! Approval covers day-to-day work, not administration, even when the host
//! token could administer the repository (ADR-0095). Both tables are
//! allowlists: a route GitHub adds later, or an encoded or re-cased spelling
//! of a known one, matches nothing and is denied.
//!
//! In a pattern, `*` is one non-empty segment and a final `**` is any
//! remainder. Put `**` only where every route below the prefix is acceptable.

/// `GET` patterns, relative to the repository. The empty pattern is the
/// repository itself.
const READ_ROUTES: &[&str] = &[
    "",
    "actions/artifacts/**",
    "actions/cache/usage",
    "actions/caches",
    "actions/concurrency_groups/**",
    "actions/jobs/**",
    "actions/runs/**",
    "actions/workflows/**",
    "assignees/**",
    "attestations/*",
    "branches/**",
    "check-runs/**",
    "check-suites/**",
    "codeowners/errors",
    "comments/**",
    "commits/**",
    "community/profile",
    "compare/**",
    "contents/**",
    "contributors",
    "dependency-graph/compare/**",
    "dependency-graph/sbom/**",
    "deployments/**",
    "environments",
    "environments/*",
    "events",
    "forks",
    "git/**",
    "issue-types",
    "issues/**",
    "labels/**",
    "languages",
    "license",
    "milestones/**",
    "pulls/**",
    "readme/**",
    "releases/**",
    "rules/branches/**",
    "rulesets/**",
    "stacks/**",
    "stargazers/**",
    "stats/*",
    "subscribers",
    "subscription",
    "tags",
    "tarball/**",
    "topics",
    "zipball/**",
];

/// Every non-`GET` route, one method at a time: GitHub also takes `POST` on
/// some `PATCH` routes, so `POST` to the repository must not be implied.
const WRITE_ROUTES: &[(&str, &str)] = &[
    // contents and git data
    ("PUT", "contents/**"),
    ("DELETE", "contents/**"),
    ("POST", "git/blobs"),
    ("POST", "git/commits"),
    ("POST", "git/refs"),
    ("PATCH", "git/refs/**"),
    ("DELETE", "git/refs/**"),
    ("POST", "git/tags"),
    ("POST", "git/trees"),
    ("POST", "merges"),
    ("POST", "merge-upstream"),
    ("POST", "commits/*/comments"),
    ("PATCH", "comments/*"),
    ("DELETE", "comments/*"),
    ("POST", "comments/*/reactions"),
    ("DELETE", "comments/*/reactions/*"),
    // issues
    ("POST", "issues"),
    ("PATCH", "issues/*"),
    ("POST", "issues/*/comments"),
    ("POST", "issues/*/assignees"),
    ("DELETE", "issues/*/assignees"),
    ("POST", "issues/*/labels"),
    ("PUT", "issues/*/labels"),
    ("DELETE", "issues/*/labels"),
    ("DELETE", "issues/*/labels/*"),
    ("PUT", "issues/*/lock"),
    ("DELETE", "issues/*/lock"),
    ("POST", "issues/*/reactions"),
    ("DELETE", "issues/*/reactions/*"),
    ("POST", "issues/*/sub_issues"),
    ("PATCH", "issues/*/sub_issues/priority"),
    ("DELETE", "issues/*/sub_issue"),
    ("POST", "issues/*/dependencies/blocked_by"),
    ("DELETE", "issues/*/dependencies/blocked_by/*"),
    ("POST", "issues/*/issue-field-values"),
    ("PUT", "issues/*/issue-field-values"),
    ("DELETE", "issues/*/issue-field-values/*"),
    ("POST", "issues/*/relates_to"),
    ("DELETE", "issues/*/relates_to/*"),
    ("POST", "issues/*/suggestions/*/approve"),
    ("POST", "issues/*/suggestions/*/dismiss"),
    ("POST", "issues/*/artifacts"),
    ("PATCH", "issues/*/artifacts/*"),
    ("DELETE", "issues/*/artifacts/*"),
    ("PATCH", "issues/comments/*"),
    ("DELETE", "issues/comments/*"),
    ("PUT", "issues/comments/*/pin"),
    ("DELETE", "issues/comments/*/pin"),
    ("POST", "issues/comments/*/reactions"),
    ("DELETE", "issues/comments/*/reactions/*"),
    ("POST", "labels"),
    ("PATCH", "labels/*"),
    ("DELETE", "labels/*"),
    ("POST", "milestones"),
    ("PATCH", "milestones/*"),
    ("DELETE", "milestones/*"),
    // pull requests
    ("POST", "pulls"),
    ("PATCH", "pulls/*"),
    ("PUT", "pulls/*/merge"),
    ("PUT", "pulls/*/merge-async"),
    ("PUT", "pulls/*/update-branch"),
    ("POST", "pulls/*/comments"),
    ("POST", "pulls/*/comments/*/replies"),
    ("POST", "pulls/*/requested_reviewers"),
    ("DELETE", "pulls/*/requested_reviewers"),
    ("POST", "pulls/*/requested_reviewers/rerequest"),
    ("POST", "pulls/*/copilot-code-review"),
    ("POST", "pulls/*/reviews"),
    ("PUT", "pulls/*/reviews/*"),
    ("DELETE", "pulls/*/reviews/*"),
    ("PUT", "pulls/*/reviews/*/dismissals"),
    ("POST", "pulls/*/reviews/*/events"),
    ("PATCH", "pulls/comments/*"),
    ("DELETE", "pulls/comments/*"),
    ("POST", "pulls/comments/*/reactions"),
    ("DELETE", "pulls/comments/*/reactions/*"),
    ("PUT", "pulls/*/artifacts/*"),
    ("PATCH", "pulls/*/artifacts/*"),
    ("DELETE", "pulls/*/artifacts/*"),
    ("POST", "stacks"),
    ("POST", "stacks/*/add"),
    ("POST", "stacks/*/unstack"),
    // checks and statuses
    ("POST", "statuses/*"),
    ("POST", "check-runs"),
    ("PATCH", "check-runs/*"),
    ("POST", "check-runs/*/rerequest"),
    ("POST", "check-suites"),
    ("POST", "check-suites/*/rerequest"),
    // releases
    ("POST", "releases"),
    ("POST", "releases/generate-notes"),
    ("PATCH", "releases/*"),
    ("DELETE", "releases/*"),
    ("POST", "releases/*/assets"),
    ("POST", "releases/*/reactions"),
    ("DELETE", "releases/*/reactions/*"),
    ("PATCH", "releases/assets/*"),
    ("DELETE", "releases/assets/*"),
    // Actions runs. Approving a fork's run or a protected deployment is a
    // maintainer's gate, so neither is listed.
    ("POST", "actions/jobs/*/rerun"),
    ("POST", "actions/runs/*/rerun"),
    ("POST", "actions/runs/*/rerun-failed-jobs"),
    ("POST", "actions/runs/*/cancel"),
    ("POST", "actions/runs/*/force-cancel"),
    ("DELETE", "actions/runs/*"),
    ("DELETE", "actions/runs/*/logs"),
    ("POST", "actions/workflows/*/dispatches"),
    ("DELETE", "actions/artifacts/*"),
    ("DELETE", "actions/caches"),
    ("DELETE", "actions/caches/*"),
];

/// `route` is the query-less path after `/repos/{owner}/{repo}`: empty for the
/// repository itself, otherwise starting with `/`.
///
/// `method` matches byte for byte, as the proxy's own method rules do.
pub(super) fn permits(method: &str, route: &str) -> bool {
    let route = match route.strip_prefix('/') {
        // A trailing slash on the repository is not the repository.
        Some("") => return false,
        Some(rest) => rest,
        None => route,
    };
    if method == "GET" {
        READ_ROUTES.iter().any(|pattern| matches(pattern, route))
    } else {
        WRITE_ROUTES
            .iter()
            .any(|(allowed, pattern)| *allowed == method && matches(pattern, route))
    }
}

fn matches(pattern: &str, route: &str) -> bool {
    let mut segments = route.split('/');
    for expected in pattern.split('/') {
        if expected == "**" {
            return true;
        }
        let Some(segment) = segments.next() else {
            return false;
        };
        let matched = match expected {
            "*" => !segment.is_empty(),
            literal => literal == segment,
        };
        if !matched {
            return false;
        }
    }
    segments.next().is_none()
}
