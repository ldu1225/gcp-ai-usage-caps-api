"""Readiness categories `vpcsc` (VPC Service Controls) and `network` (hub VPC egress, Private Google Access, NAT, DNS).

VPC Service Controls are evaluated through Access Context Manager (read-only): every access policy of the project's
organization is listed with its service perimeters (enforced `status` and dry-run `spec`). For each project the
regular perimeter containing `projects/<number>` is found; for every managed project the hub->managed path is checked:
when the two projects sit in different perimeters (or one inside, one outside) and the boundary restricts services the
product calls, the run reports a cross-project failure with ready-to-paste ingress/egress rules (runtime & enforcer
service accounts for API calls, Log Router writer identities for sinks), unless a perimeter bridge or matching rules
already exist.
"""

from __future__ import annotations

import urllib.parse

from .readiness_core import (ACM_V1, BQ_V2, COMPUTE_V1, DNS_V1, DOCS, LOGGING_V2, SERVICEUSAGE_V1, check, is_vpcsc,
                              reason_of, skipped)

# Google APIs the product calls across projects (runtime/enforcer SAs) that a perimeter can restrict.
PRODUCT_SERVICES = ("logging.googleapis.com", "bigquery.googleapis.com", "iam.googleapis.com",
                    "orgpolicy.googleapis.com", "cloudquotas.googleapis.com", "discoveryengine.googleapis.com",
                    "aiplatform.googleapis.com", "pubsub.googleapis.com", "cloudresourcemanager.googleapis.com",
                    "monitoring.googleapis.com", "serviceusage.googleapis.com", "businessaicode.googleapis.com",
                    "cloudidentity.googleapis.com")
# Services the hub itself needs inside its own perimeter.
HUB_SERVICES = PRODUCT_SERVICES + ("storage.googleapis.com", "run.googleapis.com", "secretmanager.googleapis.com",
                                   "artifactregistry.googleapis.com", "cloudbuild.googleapis.com",
                                   "cloudscheduler.googleapis.com", "iamcredentials.googleapis.com",
                                   "cloudbilling.googleapis.com", "billingbudgets.googleapis.com")
SINK_SERVICES = ("bigquery.googleapis.com", "pubsub.googleapis.com")
ANY_IDENTITY_TYPES = ("ANY_IDENTITY", "ANY_SERVICE_ACCOUNT")
# Cheap read-only probes of services the installer itself calls from the workstation (first restricted one wins).
CALLER_PROBES = (
    ("serviceusage.googleapis.com", SERVICEUSAGE_V1 + "/projects/{p}/services?pageSize=1&filter=state:ENABLED"),
    ("logging.googleapis.com", LOGGING_V2 + "/projects/{p}/sinks?pageSize=1"),
    ("bigquery.googleapis.com", BQ_V2 + "/projects/{p}/datasets?maxResults=1"),
    ("storage.googleapis.com", "https://storage.googleapis.com/storage/v1/b?project={p}&maxResults=1"),
)
INSTALLER_LEVEL = "caps_installer"
# Organization / folder level reads and writes of the runtime (org policy model governance, folder/org scope
# discovery, aggregated sinks, scope-level deny policies). Their target is outside every perimeter, so a hub inside a
# perimeter that restricts these services needs an egress rule (resources "*") for its service accounts.
ORG_EGRESS_SERVICES = ("orgpolicy.googleapis.com", "logging.googleapis.com", "cloudresourcemanager.googleapis.com",
                       "iam.googleapis.com")


def _use_bq(run) -> bool:
    return bool(getattr(run, "use_bigquery", True))


def _filter_bq(services, run) -> tuple[str, ...]:
    if _use_bq(run):
        return tuple(services)
    return tuple(s for s in services if s != "bigquery.googleapis.com")


# ---------------------------------------------------------------------------
# Access Context Manager readers
# ---------------------------------------------------------------------------

def org_perimeters(run, org: str):
    """(perimeters, err) for every access policy of `org`. Each perimeter:
    {name, title, policy, type, status, spec, dry_run}."""
    key = "org:" + org
    cached = run.fact(key, "perimeters")
    if cached is not None:
        return cached, run.fact(key, "perimeters_err")
    try:
        policies, _ = run.paginate("%s/accessPolicies" % ACM_V1, "accessPolicies",
                                   params={"parent": "organizations/%s" % org}, page_size=100, max_pages=3)
    except Exception as err:  # pylint: disable=broad-except
        run.set_fact(key, "perimeters", [])
        run.set_fact(key, "perimeters_err", err)
        return [], err
    tasks = {}
    scoped = {str(pol.get("name") or ""): bool(pol.get("scopes")) for pol in policies}
    # Live finding (v1.4.2 VPC-SC verification): perimeters of a folder/project-scoped policy were not enforced
    # until the organization also had an organization-level (unscoped) access policy.
    run.set_fact(key, "org_level_policy", any(not s for s in scoped.values()))
    for pol in policies:
        name = str(pol.get("name") or "")
        if name.startswith("accessPolicies/"):
            tasks[name] = (lambda n=name: run.paginate("%s/%s/servicePerimeters" % (ACM_V1, n), "servicePerimeters",
                                                       page_size=100, max_pages=5)[0])
    res = run.parallel(tasks)
    out, first_err = [], None
    for pname, (ok, value) in res.items():
        if not ok:
            first_err = first_err or value
            continue
        for per in value or []:
            out.append({
                "name": str(per.get("name") or ""),
                "title": str(per.get("title") or str(per.get("name") or "").rsplit("/", 1)[-1]),
                "policy": pname.split("/", 1)[-1],
                "type": str(per.get("perimeterType") or "PERIMETER_TYPE_REGULAR"),
                "status": per.get("status") if isinstance(per.get("status"), dict) else {},
                "spec": per.get("spec") if isinstance(per.get("spec"), dict) else {},
                "dry_run": bool(per.get("useExplicitDryRunSpec")),
                "scoped": scoped.get(pname, False),
            })
    err = first_err if (not out and first_err is not None) else None
    # Some access policies listed their perimeters and at least one did not: a project that is in no perimeter we
    # could read may still be in one we could not (vpcsc_checks reports that as "could not verify", never as a pass).
    run.set_fact(key, "perimeters_partial_err", first_err if (out and first_err is not None) else None)
    run.set_fact(key, "perimeters", out)
    run.set_fact(key, "perimeters_err", err)
    return out, err


def _restricted(section: dict) -> list[str]:
    svcs = [str(s) for s in section.get("restrictedServices") or []]
    if "*" in svcs:
        return sorted(set(svcs + list(HUB_SERVICES)) - {"*"})
    return svcs


def locate(perimeters: list[dict], number: str) -> dict:
    """{'enforced': perimeter|None, 'dry_run': perimeter|None, 'bridges': [names]} for projects/<number>."""
    member = "projects/%s" % number
    found = {"enforced": None, "dry_run": None, "bridges": []}
    for per in perimeters:
        in_status = member in (per["status"].get("resources") or [])
        in_spec = member in (per["spec"].get("resources") or [])
        if per["type"] == "PERIMETER_TYPE_BRIDGE":
            if in_status:
                found["bridges"].append(per["name"])
            continue
        if in_status and found["enforced"] is None:
            found["enforced"] = per
        if per["dry_run"] and in_spec and found["dry_run"] is None:
            found["dry_run"] = per
    return found


def _summary(per: dict | None) -> dict | None:
    if not per:
        return None
    st = per["status"]
    return {"name": per["name"], "title": per["title"], "policy": per["policy"],
            "restricted_services": _restricted(st),
            "vpc_accessible_services": st.get("vpcAccessibleServices") or {},
            "ingress_rules": len(st.get("ingressPolicies") or []),
            "egress_rules": len(st.get("egressPolicies") or [])}


# ---------------------------------------------------------------------------
# Per-project VPC-SC checks
# ---------------------------------------------------------------------------

def vpcsc_checks(run, pid: str, *, include_accessible: bool = True) -> list[dict]:
    title = ("VPC 서비스 제어 경계", "VPC Service Controls perimeter")
    cid = "vpcsc.perimeter"
    number = run.project_number(pid)
    org = run.org_of(pid)
    if not number:
        return [skipped(cid, "vpcsc", *title, "project number unknown", what="the project number")]
    if not org:
        run.set_fact(pid, "perimeter", None)
        return [check(cid, "vpcsc", "pass", *title, "No organization: the project cannot be in a service perimeter.")]
    perimeters, err = org_perimeters(run, org)
    if err is not None:
        run.set_fact(pid, "perimeter_unknown", True)
        return [skipped(cid, "vpcsc", *title, err, what="Access Context Manager perimeters of organization %s "
                        "(roles/accesscontextmanager.policyReader on the organization)" % org, docs_url=DOCS["vpcsc"])]
    loc = locate(perimeters, number)
    run.set_fact(pid, "perimeter", loc["enforced"])
    run.set_fact(pid, "bridges", loc["bridges"])
    out = []
    used = _filter_bq(HUB_SERVICES if run.is_hub(pid) else PRODUCT_SERVICES, run)
    partial_err = run.fact("org:" + org, "perimeters_partial_err")
    if loc["enforced"] is None and partial_err is not None:
        run.set_fact(pid, "perimeter_unknown", True)
        out.append(skipped(cid, "vpcsc", *title, partial_err,
                           what="the service perimeters of every access policy of organization %s (the project is in "
                                "none of the perimeters that could be read, but at least one access policy could not "
                                "be read)" % org, docs_url=DOCS["vpcsc"]))
    elif loc["enforced"] is None:
        out.append(check(cid, "vpcsc", "pass", *title, "Project %s is not inside an enforced service perimeter." % pid,
                         data={"perimeter": None, "bridges": loc["bridges"]}))
    else:
        summ = _summary(loc["enforced"])
        overlap = [s for s in used if s in summ["restricted_services"]]
        status = "warn" if overlap else "info"
        detail = ("Project %s is inside perimeter '%s' (policy %s). Restricted services used by this product: %s."
                  % (pid, summ["title"], summ["policy"], ", ".join(s.split(".")[0] for s in overlap) or "none"))
        if overlap and run.is_hub(pid):
            detail += (" Callers outside the perimeter (portals, the installer's workstation) need an ingress rule or "
                       "access level. Cloud Run counts as inside the perimeter only through VPC egress: the installer "
                       "deploys it with Direct VPC egress (all-traffic) on a Private Google Access subnet (auto-created "
                       "unless --vpc-network/--vpc-subnet are given).")
            run.adapt("vpcsc_restricted", overlap)
        out.append(check(cid, "vpcsc", status, *title, detail, impact=["usage", "deployment"] if overlap else [],
                         data={"perimeter": summ, "restricted_used": overlap}, docs_url=DOCS["vpcsc"]))
        if loc["enforced"].get("scoped") and run.fact("org:" + org, "org_level_policy") is False:
            out.append(check("vpcsc.scoped_policy_enforcement", "vpcsc", "warn",
                             "범위 지정 정책 경계의 적용 여부", "Scoped-policy perimeter enforcement",
                             "Perimeter '%s' belongs to the scoped access policy %s, and organization %s has no "
                             "organization-level access policy. In live testing such perimeters were not enforced "
                             "until an organization-level policy existed: requests the perimeter should block may "
                             "still succeed. Create the organization policy (it can stay empty)."
                             % (summ["title"], summ["policy"], org),
                             impact=["security"], data={"policy": summ["policy"]}, docs_url=DOCS["vpcsc"],
                             commands=["gcloud access-context-manager policies create --organization=%s "
                                       "--title=org-access-policy" % org]))
        if run.is_hub(pid) and include_accessible:
            out.extend(_accessible_services(run, pid, summ))
        probe = caller_access_check(run, pid, loc["enforced"], summ)
        if probe:
            out.append(probe)
    if loc["dry_run"] is not None:
        spec = loc["dry_run"]["spec"]
        overlap = [s for s in used if s in _restricted(spec)]
        out.append(check("vpcsc.dry_run", "vpcsc", "info", "VPC-SC 드라이런 경계", "VPC-SC dry-run perimeter",
                         "Project %s is in the dry-run configuration of perimeter '%s' (restricts %s). Violations are "
                         "only logged now but will block once enforced." % (pid, loc["dry_run"]["title"],
                                                                            ", ".join(overlap) or "no used services"),
                         data={"perimeter": loc["dry_run"]["name"], "restricted_used": overlap}))
    return out


def caller_member(email: str) -> str:
    email = str(email or "").strip()
    if not email:
        return "user:INSTALLER_EMAIL"
    if email.startswith("serviceAccount:") or email.startswith("user:"):
        return email
    return ("serviceAccount:%s" if email.endswith(".gserviceaccount.com") else "user:%s") % email


def caller_remediation(per: dict, caller: str) -> list[str]:
    """Exact commands that let the installer workstation reach a perimeter: an IP access level (option A) or an
    ingress rule for the installer identity (option B)."""
    pname = per["name"].rsplit("/", 1)[-1]
    pol = per["policy"]
    member = caller_member(caller)
    level = "accessPolicies/%s/accessLevels/%s" % (pol, INSTALLER_LEVEL)
    ingress = ("- ingressFrom:\n    identities:\n    - %s\n    sources:\n    - accessLevel: \"*\"\n  ingressTo:\n"
               "    operations:\n    - serviceName: \"*\"\n    resources:\n    - \"*\"\n" % member)
    return [
        "# VPC-SC perimeter '%s' (policy %s) blocks this workstation. Option A: access level for its public egress "
        "IP (roles/accesscontextmanager.policyAdmin):" % (pname, pol),
        "MY_IP=\"$(curl -s https://ifconfig.me)\"; case \"$MY_IP\" in *:*) MY_CIDR=\"$MY_IP/128\" ;; "
        "*) MY_CIDR=\"$MY_IP/32\" ;; esac",
        "printf -- '- ipSubnetworks:\\n  - %s\\n' \"$MY_CIDR\" > caps-installer-level.yaml",
        "gcloud access-context-manager levels describe %s --policy=%s >/dev/null 2>&1 || "
        "gcloud access-context-manager levels create %s --policy=%s --title=%s "
        "--basic-level-spec=caps-installer-level.yaml" % (INSTALLER_LEVEL, pol, INSTALLER_LEVEL, pol, INSTALLER_LEVEL),
        "gcloud access-context-manager perimeters update %s --policy=%s --add-access-levels=%s" % (pname, pol, level),
        "# Option B (instead of A): ingress rule for the installer identity %s from any source. "
        "--set-ingress-policies REPLACES the perimeter's ingress rules: merge with the existing ones first." % member,
        "cat > caps-installer-ingress-%s.yaml <<'YAML'\n%sYAML" % (pname, ingress),
        "# gcloud access-context-manager perimeters update %s --policy=%s "
        "--set-ingress-policies=caps-installer-ingress-%s.yaml" % (pname, pol, pname),
        "# VPC-SC changes take a few minutes to propagate. Then re-run the same install command (it is idempotent).",
    ]


def caller_access_check(run, pid: str, per: dict, summ: dict) -> dict | None:
    """vpcsc.caller_access: can the identity running the preflight (the installer workstation) reach the restricted
    services of the perimeter around `pid`? Only evaluated outside Cloud Run (the runtime is inside the perimeter).

    A VPC-SC denial here is blocking: prepare.sh / deploy.sh would fail half-way (enable APIs, datasets, sinks,
    buckets...), so the installer stops before creating anything and prints the access level / ingress rule."""
    if getattr(run, "identity_mode", "caller") == "caller":
        return None
    restricted = set(summ.get("restricted_services") or [])
    probes = CALLER_PROBES if _use_bq(run) else tuple((s, u) for s, u in CALLER_PROBES if s != "bigquery.googleapis.com")
    probe = next(((svc, url) for svc, url in probes if svc in restricted), None)
    title = ("설치 워크스테이션의 VPC-SC 경계 접근", "Installer workstation access through the VPC-SC perimeter")
    if probe is None:
        return check("vpcsc.caller_access", "vpcsc", "pass", *title,
                     "Perimeter '%s' does not restrict the services the installer calls directly." % summ["title"])
    svc, url = probe
    number = run.project_number(pid) or pid
    _, err = run.try_call("GET", url.format(p=urllib.parse.quote(str(number), safe="")), project_hint=pid,
                          memo=False)
    caller = getattr(run, "caller", "") or ""
    data = {"perimeter": per["name"], "policy": per["policy"], "probe_service": svc,
            "caller": caller_member(caller) if caller else None}
    if err is None:
        return check("vpcsc.caller_access", "vpcsc", "pass", *title,
                     "This workstation reaches %s in %s through perimeter '%s' (access level or ingress rule)."
                     % (svc, pid, summ["title"]), data=data)
    if not is_vpcsc(err):
        return check("vpcsc.caller_access", "vpcsc", "info", *title,
                     "Probe of %s in %s was not refused by VPC Service Controls (%s)." % (svc, pid, reason_of(err)),
                     data=data)
    return check("vpcsc.caller_access", "vpcsc", "fail", *title,
                 "VPC Service Controls perimeter '%s' (policy %s) refuses %s requests from this workstation%s to %s. "
                 "The installer enables APIs and creates datasets, sinks, buckets, secrets, the image and Cloud Run "
                 "from here, so it stops now without creating anything. Attach an access level for this machine's "
                 "public IP to the perimeter (option A) or add an ingress rule for the installer identity (option B), "
                 "wait a few minutes, then re-run the same command."
                 % (summ["title"], per["policy"], svc, (" (%s)" % caller) if caller else "", pid),
                 impact=["deployment"], commands=caller_remediation(per, caller), data=data, docs_url=DOCS["vpcsc"])


def _get_adaptation(run, key: str, default=None):
    if hasattr(run, "adaptation"):
        return run.adaptation(key, default)
    lock = getattr(run, "_lock", None)
    if lock is not None:
        with lock:
            return run.adaptations.get(key, default)
    return run.adaptations.get(key, default)


def hub_accessible_services_check(run) -> list[dict]:
    """Evaluates vpcsc.accessible_services for the hub after orgpolicy checks have populated vpc_egress_required."""
    per = run.fact(run.hub, "perimeter")
    if not per:
        return []
    return _accessible_services(run, run.hub, _summary(per))


def _accessible_services(run, pid, summ) -> list[dict]:
    vas = summ.get("vpc_accessible_services") or {}
    if not vas.get("enableRestriction"):
        return []
    allowed = [str(s) for s in vas.get("allowedServices") or []]
    if "RESTRICTED-SERVICES" in allowed:
        allowed = sorted(set(allowed) | set(summ["restricted_services"]))
    missing = [s for s in _filter_bq(HUB_SERVICES, run) if s not in allowed and "*" not in allowed]
    title = ("VPC 접근 가능 서비스 제한", "VPC accessible services restriction")
    uses_vpc = bool(run.vpc_network and run.vpc_subnet) or bool(_get_adaptation(run, "vpc_egress_required"))
    if not missing:
        return [check("vpcsc.accessible_services", "vpcsc", "pass", *title, "All services used are VPC-accessible.")]
    return [check("vpcsc.accessible_services", "vpcsc", "warn" if uses_vpc else "info", *title,
                  "The perimeter limits which services are reachable from its VPC networks; not allowed: %s. With "
                  "Direct VPC egress (all-traffic) those calls from Cloud Run fail." % ", ".join(missing[:12]),
                  impact=["usage"] if uses_vpc else [], data={"not_accessible": missing})]


# ---------------------------------------------------------------------------
# Cross-project hub <-> managed path
# ---------------------------------------------------------------------------

def _rule_identities(rules: list, side: str) -> tuple[set, bool]:
    ids, any_id = set(), False
    for rule in rules or []:
        frm = (rule or {}).get(side) or {}
        for ident in frm.get("identities") or []:
            ids.add(str(ident).lower())
        if str(frm.get("identityType") or "") in ANY_IDENTITY_TYPES:
            any_id = True
    return ids, any_id


def _yaml_ops(services) -> list[str]:
    lines = ["    operations:"]
    for svc in services:
        lines += ["    - serviceName: %s" % svc, "      methodSelectors:", "      - method: \"*\""]
    return lines


def ingress_yaml(identities, sources_project_number: str | None, services, target_number: str) -> str:
    lines = ["- ingressFrom:", "    identities:"] + ["    - %s" % i for i in identities] + ["    sources:"]
    if sources_project_number:
        lines.append("    - resource: projects/%s" % sources_project_number)
    else:
        lines.append("    - accessLevel: \"*\"")
    lines.append("  ingressTo:")
    lines += _yaml_ops(services)
    lines += ["    resources:", "    - projects/%s" % target_number]
    return "\n".join(lines) + "\n"


def egress_yaml(identities, services, target_number: str) -> str:
    lines = ["- egressFrom:", "    identities:"] + ["    - %s" % i for i in identities] + ["  egressTo:"]
    lines += _yaml_ops(services)
    lines += ["    resources:", "    - projects/%s" % target_number]
    return "\n".join(lines) + "\n"


def org_egress_yaml(identities, services) -> str:
    lines = ["- egressFrom:", "    identities:"] + ["    - %s" % i for i in identities] + ["  egressTo:"]
    lines += _yaml_ops(services)
    lines += ["    resources:", "    - \"*\""]
    return "\n".join(lines) + "\n"


def _egress_to_any(rules, sas, services=None) -> bool:
    """True when egress rules let every product SA (or any identity) call every required service on resources '*'."""
    needed = ORG_EGRESS_SERVICES if services is None else services
    return _rules_cover(rules, "egressFrom", "egressTo", sas, needed, "*")


def org_egress_commands(run, per: dict, services) -> list[str]:
    sas = ["serviceAccount:%s" % run.runtime_sa, "serviceAccount:%s" % run.enforcer_sa]
    pname = per["name"].rsplit("/", 1)[-1]
    fname = "vpcsc-egress-hub-org-%s.yaml" % run.hub
    return ["cat > %s <<'YAML'\n%sYAML" % (fname, org_egress_yaml(sas, services)),
            "# Merge with the perimeter's existing egress rules first (--set-egress-policies REPLACES them):\n"
            "# gcloud access-context-manager perimeters update %s --policy=%s --set-egress-policies=%s"
            % (pname, per["policy"], fname)]


def hub_org_egress_check(run) -> dict | None:
    """vpcsc.hub_org_egress: hub perimeter vs organization/folder-level calls of the runtime and enforcer."""
    per = run.fact(run.hub, "perimeter")
    if not per:
        return None
    services = [s for s in ORG_EGRESS_SERVICES if s in _restricted(per["status"])]
    if not services:
        return None
    title = ("허브 경계의 조직/폴더 수준 호출", "Hub perimeter egress to organization/folder level")
    sas = ["serviceAccount:%s" % run.runtime_sa, "serviceAccount:%s" % run.enforcer_sa]
    if _egress_to_any(per["status"].get("egressPolicies"), sas, services):
        return check("vpcsc.hub_org_egress", "vpcsc", "pass", *title,
                     "Perimeter '%s' has an egress rule to '*' for the runtime and enforcer service accounts."
                     % per["title"])
    return check("vpcsc.hub_org_egress", "vpcsc", "warn", *title,
                 "The hub is inside perimeter '%s', which restricts %s. Organization- and folder-level resources "
                 "(organization policies for model governance, folder/organization scope discovery and sinks, "
                 "scope-level deny policies, custom constraints) are outside every perimeter, so these calls of the "
                 "runtime/enforcer are refused (live: NO_MATCHING_ACCESS_LEVEL on organizations/*/customConstraints "
                 "and folders/*/sinks) until the egress rule below is added. Project-level caps, usage and "
                 "enforcement inside the perimeter are unaffected." % (per["title"], ", ".join(services)),
                 impact=["model_governance", "scope"], commands=org_egress_commands(run, per, services),
                 data={"services": services}, docs_url=DOCS["vpcsc"])


def _identity_matches(frm: dict, ident: str) -> bool:
    low = str(ident).lower()
    ids = {str(i).lower() for i in frm.get("identities") or []}
    itype = str(frm.get("identityType") or "")
    if itype == "ANY_IDENTITY":
        return True
    if itype == "ANY_SERVICE_ACCOUNT":
        return low.startswith("serviceaccount:")
    return low in ids


def _identities_match(frm: dict, identities) -> bool:
    return all(_identity_matches(frm, i) for i in identities)


def _op_covers_all_methods(op: dict) -> bool:
    """True when an ApiOperation allows all methods of its service (no methodSelectors, or contains '*')."""
    selectors = op.get("methodSelectors")
    if not selectors:
        return True
    return any(
        isinstance(ms, dict) and (str(ms.get("method") or "") == "*" or str(ms.get("permission") or "") == "*")
        for ms in selectors
    )


def _covered_services(to: dict) -> set[str] | None:
    """Returns None when operations cover '*' with all methods, else the set of fully-covered service names."""
    names: set[str] = set()
    for op in to.get("operations") or []:
        if not isinstance(op, dict):
            continue
        svc = str(op.get("serviceName") or "")
        if not svc or not _op_covers_all_methods(op):
            continue
        if svc == "*":
            return None
        names.add(svc)
    return names


def _rules_cover(rules, side_from: str, side_to: str, identities, services, target_number,
                 source_number=None) -> bool:
    """True when the rules let every identity in `identities` call every one of `services` on target (different
    identities and services may be satisfied by separate rules). Ingress rules must also accept the source."""
    if not identities or not services:
        return True
    target = "*" if str(target_number) == "*" else "projects/%s" % target_number
    for ident in identities:
        remaining = set(services)
        for rule in rules or []:
            frm = (rule or {}).get(side_from) or {}
            to = (rule or {}).get(side_to) or {}
            if not _identity_matches(frm, ident):
                continue
            res = [str(r) for r in to.get("resources") or []]
            if "*" not in res and target not in res:
                continue
            if side_from == "ingressFrom":
                srcs = frm.get("sources") or []
                ok_src = any(str(s.get("accessLevel") or "") == "*" or
                             (source_number and str(s.get("resource") or "") == "projects/%s" % source_number)
                             for s in srcs if isinstance(s, dict))
                if not ok_src:
                    continue
            covered = _covered_services(to)
            if covered is None:
                remaining.clear()
                break
            remaining -= covered
            if not remaining:
                break
        if remaining:
            return False
    return True


def _sink_writers(run, managed: str, man_num: str) -> tuple[list[str], bool]:
    """(writer_identities, unique_writer_unknown) for sinks routing from `managed` into the hub/audit project."""
    default_writer = "serviceAccount:service-%s@gcp-sa-logging.iam.gserviceaccount.com" % (man_num or "MANAGED_NUMBER")
    discovered = run.fact(managed, "sink_writers")
    if discovered is None and not run.fact(managed, "sinks_unreadable") and hasattr(run, "paginate"):
        try:
            sinks, _ = run.paginate("%s/projects/%s/sinks" % (LOGGING_V2, urllib.parse.quote(managed, safe="")),
                                    "sinks", page_size=200, max_pages=3, project_hint=managed)
            target_projects = {run.hub, getattr(run, "dataset_project", run.hub)}
            found = []
            for s in sinks:
                if s.get("disabled") or s.get("name") in ("_Required", "_Default"):
                    continue
                w = str(s.get("writerIdentity") or "").strip()
                dest = str(s.get("destination") or "")
                if not w:
                    continue
                parts = dest.split("/")
                proj = parts[parts.index("projects") + 1] if (
                    "projects" in parts and parts.index("projects") + 1 < len(parts)) else ""
                if (_use_bq(run) and dest.startswith("bigquery.googleapis.com/") and proj in target_projects) or (
                        dest.startswith("pubsub.googleapis.com/") and proj == run.hub):
                    norm_w = w if ":" in w else "serviceAccount:" + w
                    if norm_w not in found:
                        found.append(norm_w)
            discovered = found
        except Exception:  # pylint: disable=broad-except
            discovered = []
    writers = []
    for w in (discovered or []):
        s = str(w or "").strip()
        if not s:
            continue
        norm_w = s if ":" in s else "serviceAccount:" + s
        if norm_w not in writers:
            writers.append(norm_w)
    if not writers:
        return [default_writer], True
    return writers, False


def cross_project_check(run, managed: str) -> dict | None:
    """vpcsc.cross_project for one managed project (None when there is nothing to say)."""
    title = ("허브-관리 프로젝트 간 VPC-SC 경로", "Hub <-> managed project VPC-SC path")
    cid = "vpcsc.cross_project"
    if run.fact(run.hub, "perimeter_unknown") or run.fact(managed, "perimeter_unknown"):
        item = check(cid, "vpcsc", "skip", *title,
                     "Perimeters could not be read for %s or the hub; the hub->%s path cannot be verified. Watch for "
                     "VPC-SC denials (vpcsc.denials)." % (managed, managed))
        item["project"] = managed
        return item
    hub_per = run.fact(run.hub, "perimeter")
    man_per = run.fact(managed, "perimeter")
    hub_name = hub_per["name"] if hub_per else None
    man_name = man_per["name"] if man_per else None
    if hub_name == man_name:
        if hub_name is None:
            return None
        item = check(cid, "vpcsc", "pass", *title, "Hub and %s share perimeter '%s'." % (managed, hub_per["title"]))
        item["project"] = managed
        return item
    restricted = set()
    if man_per:
        restricted |= set(_restricted(man_per["status"]))
    if hub_per:
        restricted |= set(_restricted(hub_per["status"]))
    prod_svcs = _filter_bq(PRODUCT_SERVICES, run)
    sink_svcs = _filter_bq(SINK_SERVICES, run)
    services = [s for s in prod_svcs if s in restricted]
    sink_services = [s for s in sink_svcs if hub_per and s in _restricted(hub_per["status"])]
    if not services and not sink_services:
        item = check(cid, "vpcsc", "pass", *title,
                     "Hub and %s are in different perimeters, but no service this product uses is restricted." % managed)
        item["project"] = managed
        return item
    shared_bridge = set(run.fact(run.hub, "bridges") or []) & set(run.fact(managed, "bridges") or [])
    if shared_bridge:
        item = check(cid, "vpcsc", "pass", *title,
                     "Hub and %s are connected by perimeter bridge %s." % (managed, sorted(shared_bridge)[0]))
        item["project"] = managed
        return item
    sas = ["serviceAccount:%s" % run.runtime_sa, "serviceAccount:%s" % run.enforcer_sa]
    hub_num = run.project_number(run.hub)
    man_num = run.project_number(managed)
    writers, writer_unknown = _sink_writers(run, managed, man_num)
    writers_display = ", ".join(w.split(":", 1)[-1] for w in writers)
    man_sink_services = [s for s in sink_svcs if man_per and s in _restricted(man_per["status"])]
    needs = []  # (key, ok, description)
    if man_per and services:
        ok = _rules_cover(man_per["status"].get("ingressPolicies"), "ingressFrom", "ingressTo", sas, services,
                          man_num, source_number=hub_num if hub_per else None)
        needs.append(("managed_ingress", ok, "ingress into %s for the runtime/enforcer service accounts" % managed))
    if hub_per and services:
        ok = _rules_cover(hub_per["status"].get("egressPolicies"), "egressFrom", "egressTo", sas, services, man_num)
        needs.append(("hub_egress", ok, "egress from the hub perimeter to %s for the runtime/enforcer service accounts"
                      % managed))
    if hub_per and sink_services:
        ok = _rules_cover(hub_per["status"].get("ingressPolicies"), "ingressFrom", "ingressTo", writers,
                          sink_services, hub_num, source_number=man_num if man_per else None)
        needs.append(("hub_ingress_sink_writer", ok, "ingress into the hub for the Log Router writer %s of %s"
                      % (writers_display, managed)))
    if man_sink_services:
        ok = _rules_cover(man_per["status"].get("egressPolicies"), "egressFrom", "egressTo", writers,
                          man_sink_services, hub_num)
        needs.append(("managed_egress_sink_writer", ok, "egress from %s's perimeter to the hub for its Log Router "
                      "writer" % managed))
    commands, yaml_blocks, missing = [], {}, []
    for key, ok, desc in needs:
        if ok:
            continue
        missing.append(desc)
        if key == "managed_ingress":
            y = ingress_yaml(sas, hub_num if hub_per else None, services, man_num or "MANAGED_NUMBER")
            per, flag, fname = man_per, "--set-ingress-policies", "vpcsc-ingress-%s.yaml" % managed
        elif key == "hub_egress":
            y = egress_yaml(sas, services, man_num or "MANAGED_NUMBER")
            per, flag, fname = hub_per, "--set-egress-policies", "vpcsc-egress-hub-to-%s.yaml" % managed
        elif key == "hub_ingress_sink_writer":
            y = ingress_yaml(writers, man_num if man_per else None, sink_services, hub_num or "HUB_NUMBER")
            per, flag, fname = hub_per, "--set-ingress-policies", "vpcsc-ingress-sinks-%s.yaml" % managed
        else:
            y = egress_yaml(writers, man_sink_services, hub_num or "HUB_NUMBER")
            per, flag, fname = man_per, "--set-egress-policies", "vpcsc-egress-sinks-%s.yaml" % managed
        yaml_blocks[key] = y
        commands.append("cat > %s <<'YAML'\n%sYAML" % (fname, y))
        commands.append("# Merge with the perimeter's existing rules first (%s REPLACES them):\n"
                        "# gcloud access-context-manager perimeters update %s --policy=%s %s=%s"
                        % (flag, per["name"].rsplit("/", 1)[-1], per["policy"], flag, fname))
    data = {"hub_perimeter": hub_name, "managed_perimeter": man_name, "restricted_services": services,
            "sink_services": sink_services, "managed_sink_services": man_sink_services,
            "sink_writers": writers, "yaml": yaml_blocks, "missing": missing}
    if writer_unknown:
        data["unique_writer_unknown"] = True
    writer_note = (
        " Note: no existing sink writer identity was discovered (checked fallback %s); if the sink uses a unique "
        "writer identity (--unique-writer-identity), verify or update the perimeter rule with its actual writerIdentity."
        % writers_display
    ) if (writer_unknown and (sink_services or man_sink_services)) else ""
    if not missing:
        item = check(cid, "vpcsc", "pass", *title,
                     "Hub (%s) and %s (%s) are in different perimeters; existing ingress/egress rules cover the product "
                     "service accounts, the services %s and the Log Router writer %s.%s"
                     % (hub_name or "none", managed, man_name or "none", ", ".join(services or sink_services),
                        writers_display, writer_note), data=data)
    else:
        item = check(cid, "vpcsc", "fail", *title,
                     "Hub (%s) and %s (%s) are separated by VPC Service Controls restricting %s. Missing: %s. Until a "
                     "perimeter administrator adds the rules below (or a perimeter bridge), the hub runtime and "
                     "enforcer cannot read logs, apply deny/model policies or quotas there, and the Log Router sink "
                     "cannot deliver into the hub dataset/topic.%s" % (hub_name or "no perimeter", managed,
                                                                       man_name or "no perimeter",
                                                                       ", ".join(services or sink_services),
                                                                       "; ".join(missing), writer_note),
                     impact=["usage", "caps_enforcement", "model_governance", "quota_management"],
                     commands=commands, data=data, docs_url=DOCS["vpcsc"])
    item["project"] = managed
    return item



def denials_check(run) -> dict | None:
    """vpcsc.denials: VPC-SC denials actually observed while running the readiness reads."""
    denials = run.vpcsc_denials_copy() if hasattr(run, "vpcsc_denials_copy") else list(run.vpcsc_denials)
    if not denials:
        return None
    items = denials[:20]
    caller_only = getattr(run, "identity_mode", "caller") != "caller"
    org_level = all(("/organizations/" in d["what"] or "/folders/" in d["what"]) for d in items)
    hub_per = run.fact(run.hub, "perimeter")
    if org_level and hub_per:
        services = sorted({d["service"] for d in items if d["service"]} & set(ORG_EGRESS_SERVICES)) or \
            list(ORG_EGRESS_SERVICES)
        return check("vpcsc.denials", "vpcsc", "warn", "VPC-SC 차단 관측", "VPC-SC denials observed",
                     "Only organization/folder-level reads were refused by VPC Service Controls (%s): the hub "
                     "perimeter '%s' needs an egress rule to '*' for the product service accounts (see "
                     "vpcsc.hub_org_egress). Project-level operation is unaffected."
                     % ("; ".join("%s %s" % (d["service"], d["what"]) for d in items), hub_per["title"]),
                     impact=["model_governance", "scope"], commands=org_egress_commands(run, hub_per, services),
                     data={"denials": items}, docs_url=DOCS["vpcsc"])
    return check("vpcsc.denials", "vpcsc", "warn" if caller_only else "fail", "VPC-SC 차단 관측",
                 "VPC-SC denials observed",
                 "Requests were refused by VPC Service Controls during the readiness run: %s. The identity running "
                 "the check (and the product runtime) needs an ingress rule or access level."
                 % "; ".join("%s %s" % (d["service"], d["project"]) for d in items),
                 impact=["usage", "deployment"], data={"denials": items}, docs_url=DOCS["vpcsc"])


# ---------------------------------------------------------------------------
# network (hub)
# ---------------------------------------------------------------------------

def _parse_subnet(run) -> tuple[str, str, str]:
    """(host_project, region, subnet_name) from hub.vpc_subnet (short name or full resource path)."""
    raw = run.vpc_subnet.strip()
    if "projects/" in raw:
        parts = raw.split("/")
        try:
            host = parts[parts.index("projects") + 1]
            region = parts[parts.index("regions") + 1] if "regions" in parts else run.region
            name = parts[-1]
            return host, region, name
        except (ValueError, IndexError):
            pass
    return run.hub, run.region, raw


def _network_name(value: str) -> str:
    return str(value or "").rstrip("/").rsplit("/", 1)[-1]


def network_checks(run) -> list[dict]:
    out = []
    required = bool(_get_adaptation(run, "vpc_egress_required"))
    title = ("Cloud Run VPC 서브넷", "Cloud Run VPC subnet")
    if not (run.vpc_network and run.vpc_subnet):
        hub_per = run.fact(run.hub, "perimeter")
        if hub_per and (set(_restricted(hub_per["status"])) & set(_filter_bq(HUB_SERVICES, run))):
            out.append(check("network.vpc.subnet", "network", "fail", *title,
                             "The hub is inside VPC-SC perimeter '%s' but Cloud Run has no VPC egress: its Google API "
                             "calls then come from Google public addresses that the perimeter treats as outside "
                             "(state bucket, BigQuery and Cloud Logging reads are refused). deploy.sh creates subnet "
                             "ai-usage-caps-run (Private Google Access) and deploys with --vpc-egress=all-traffic; or "
                             "pass --vpc-network/--vpc-subnet." % hub_per["title"],
                             impact=["usage", "caps_enforcement"], auto_fixable=True, docs_url=DOCS["run_egress"]))
            return out
        if required:
            out.append(check("network.vpc.subnet", "network", "fail", *title,
                             "Organization policy requires VPC egress but hub.vpc_network/vpc_subnet are not "
                             "configured. Pass --vpc-network/--vpc-subnet (subnet in %s with Private Google Access)."
                             % run.region, impact=["deployment"], docs_url=DOCS["run_egress"]))
        else:
            out.append(check("network.vpc.subnet", "network", "info", *title,
                             "No VPC configured: Cloud Run uses direct Google-managed egress (webhooks and Google APIs "
                             "reach the internet directly)."))
        return out
    host, region, name = _parse_subnet(run)
    url = "%s/projects/%s/regions/%s/subnetworks/%s" % (COMPUTE_V1, urllib.parse.quote(host, safe=""), region,
                                                       urllib.parse.quote(name, safe=""))
    sub, err = run.try_call("GET", url, project_hint=host)
    if err is not None:
        out.append(skipped("network.vpc.subnet", "network", *title, err,
                           what="subnetwork %s/%s/%s (compute.subnetworks.get; compute API on the host project)"
                           % (host, region, name)))
    else:
        problems = []
        if region != run.region:
            problems.append("subnet region %s differs from the Cloud Run region %s" % (region, run.region))
        if _network_name(sub.get("network")) != _network_name(run.vpc_network):
            problems.append("subnet belongs to network %s, not %s" % (_network_name(sub.get("network")),
                                                                     _network_name(run.vpc_network)))
        pga = bool(sub.get("privateIpGoogleAccess"))
        if not pga:
            problems.append("Private Google Access is off")
        data = {"host_project": host, "region": region, "subnet": name, "private_google_access": pga,
                "cidr": sub.get("ipCidrRange")}
        if problems:
            cmds = []
            if not pga:
                cmds.append("gcloud compute networks subnets update %s --region=%s --project=%s "
                            "--enable-private-ip-google-access" % (name, region, host))
            all_traffic = required or run.vpc_egress == "all-traffic"
            out.append(check("network.vpc.subnet", "network", "fail" if all_traffic else "warn", *title,
                             "Subnet %s: %s. With all-traffic egress Cloud Run cannot reach Google APIs." %
                             (name, "; ".join(problems)), impact=["usage", "deployment"], commands=cmds, data=data,
                             auto_fixable=False, docs_url=DOCS["pga"]))
        else:
            out.append(check("network.vpc.subnet", "network", "pass", *title,
                             "Subnet %s (%s) in %s has Private Google Access." % (name, sub.get("ipCidrRange"), region),
                             data=data))
    out.append(_nat_check(run, host, region))
    dns = _dns_check(run, host)
    if dns:
        out.append(dns)
    return out


def _nat_check(run, host: str, region: str) -> dict:
    title = ("Cloud NAT (외부 웹훅 송신)", "Cloud NAT for outbound webhooks")
    url = "%s/projects/%s/regions/%s/routers" % (COMPUTE_V1, urllib.parse.quote(host, safe=""), region)
    payload, err = run.try_call("GET", url, project_hint=host)
    if err is not None:
        return skipped("network.nat", "network", *title, err, what="Cloud Routers in %s/%s" % (host, region))
    net = _network_name(run.vpc_network)
    for router in (payload or {}).get("items") or []:
        if _network_name(router.get("network")) == net and router.get("nats"):
            return check("network.nat", "network", "pass", *title,
                         "Cloud NAT %s on router %s serves network %s." % (
                             router["nats"][0].get("name"), router.get("name"), net))
    return check("network.nat", "network", "warn", *title,
                 "No Cloud NAT on network %s in %s: with all-traffic egress, outbound webhooks to customer portals "
                 "and FX rate fetches over the internet fail (Google APIs still work through Private Google Access)."
                 % (net, region), impact=["webhooks", "pricing"], docs_url=DOCS["nat"],
                 commands=["gcloud compute routers create caps-nat-router --network=%s --region=%s --project=%s"
                           % (net, region, host),
                           "gcloud compute routers nats create caps-nat --router=caps-nat-router --region=%s "
                           "--project=%s --auto-allocate-nat-external-ips --nat-all-subnet-ip-ranges" % (region, host)])


def _dns_check(run, host: str) -> dict | None:
    per = run.fact(run.hub, "perimeter")
    if not per:
        return None
    title = ("restricted.googleapis.com 비공개 DNS", "Private DNS for restricted.googleapis.com")
    payload, err = run.try_call("GET", "%s/projects/%s/managedZones" % (DNS_V1, urllib.parse.quote(host, safe="")),
                                project_hint=host)
    if err is not None:
        return skipped("network.private_dns", "network", *title, err, what="Cloud DNS managed zones of %s" % host)
    net = _network_name(run.vpc_network)
    for zone in (payload or {}).get("managedZones") or []:
        if str(zone.get("dnsName") or "") == "googleapis.com." and zone.get("visibility") == "private":
            nets = [_network_name(n.get("networkUrl")) for n in
                    ((zone.get("privateVisibilityConfig") or {}).get("networks") or [])]
            if net in nets:
                return check("network.private_dns", "network", "pass", *title,
                             "Private zone %s maps googleapis.com for network %s." % (zone.get("name"), net))
    return check("network.private_dns", "network", "info", *title,
                 "The hub is inside a VPC-SC perimeter and %s has no private googleapis.com zone. Private Google "
                 "Access with the default domains works (the installer's choice); a restricted.googleapis.com zone "
                 "(199.36.153.4/30) is stricter but blocks services VPC-SC does not support, such as the Cloud "
                 "Billing Catalog used for pricing sync." % net,
                 docs_url="https://cloud.google.com/vpc-service-controls/docs/set-up-private-connectivity")
