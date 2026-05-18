#!/usr/bin/env python3
"""
istio_inspector.py — Inspect Istio ingress configuration in a Kubernetes cluster.

For every Istio Gateway in the cluster:
  1. Resolve the gateway's entry-point IPs / hostnames from the LoadBalancer
     (or NodePort / ClusterIP) Service that fronts pods matching the Gateway's
     selector.
  2. List the gateway's server entries (port, hosts, TLS settings).
  3. Find every VirtualService attached to the gateway.
  4. For each HTTP route in those VirtualServices:
        - Path match (exact / prefix / regex)
        - Destination: Service → Pod(s) → Deployment / StatefulSet / DaemonSet
        - DestinationRule applied (subset, traffic policy, mTLS)
        - AuthorizationPolicy that targets the workload, with per-path indication
        - RequestAuthentication (JWT validation rules) targeting the workload
        - PeerAuthentication (mTLS posture) targeting the workload

Output: a single self-contained HTML report:  <context>-<YYYY-MM-DD>.html

Auth: default kubeconfig + current context. Override with --kubeconfig / --context.

Dependencies:
    pip install kubernetes

Usage:
    python istio_inspector.py --output istio_report.html
"""
from __future__ import annotations

import argparse
import fnmatch
import html
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

try:
    from kubernetes import client, config
    from kubernetes.client.rest import ApiException
except ImportError:
    print(
        "ERROR: missing dependency 'kubernetes'.\n"
        "       pip install kubernetes",
        file=sys.stderr,
    )
    raise


# ============================================================================
# CONFIG — defaults; CLI flags override.
# ============================================================================

DEFAULT_KUBECONFIG = ""            # "" → kubernetes default ($KUBECONFIG or ~/.kube/config)
DEFAULT_CONTEXT = ""               # "" → current-context from kubeconfig
ISTIO_ROOT_NAMESPACE = "istio-system"   # mesh-wide policy namespace

# Istio CRD API versions to try, in order of preference.
NETWORKING_GROUP = "networking.istio.io"
SECURITY_GROUP = "security.istio.io"
NETWORKING_VERSIONS = ["v1", "v1beta1", "v1alpha3"]
SECURITY_VERSIONS = ["v1", "v1beta1"]


# ============================================================================
# Kubernetes / Istio loader
# ============================================================================

class ClusterInspector:
    """Loads core Kubernetes + Istio resources into in-memory indexes."""

    def __init__(
        self,
        kubeconfig: str = "",
        context: str = "",
        root_ns: str = ISTIO_ROOT_NAMESPACE,
    ):
        # Auth: kubeconfig path / context, falling back to in-cluster.
        loaded_from = ""
        if kubeconfig:
            config.load_kube_config(config_file=kubeconfig, context=context or None)
            loaded_from = f"kubeconfig {kubeconfig}"
        else:
            try:
                config.load_kube_config(context=context or None)
                loaded_from = "default kubeconfig"
            except config.ConfigException:
                config.load_incluster_config()
                loaded_from = "in-cluster service account"
        self.loaded_from = loaded_from

        try:
            _, active = config.list_kube_config_contexts()
            self.context_name = (context or active.get("name") or "(unknown)")
            self.cluster_name = active.get("context", {}).get("cluster") or self.context_name
        except Exception:
            self.context_name = context or "(in-cluster)"
            self.cluster_name = self.context_name

        self.root_ns = root_ns
        self.core = client.CoreV1Api()
        self.apps = client.AppsV1Api()
        self.custom = client.CustomObjectsApi()

        # Core resources (V1 objects from the python kubernetes client)
        self.services: dict[tuple[str, str], Any] = {}
        self.pods: list[Any] = []
        self.deployments: dict[tuple[str, str], Any] = {}
        self.statefulsets: dict[tuple[str, str], Any] = {}
        self.daemonsets: dict[tuple[str, str], Any] = {}
        self.replicasets: dict[tuple[str, str], Any] = {}

        # Istio resources (raw dicts from CustomObjectsApi)
        self.gateways: list[dict] = []
        self.virtualservices: list[dict] = []
        self.destinationrules: list[dict] = []
        self.authpolicies: list[dict] = []
        self.requestauths: list[dict] = []
        self.peerauths: list[dict] = []

    # --- Loading ------------------------------------------------------------

    def load_all(self) -> None:
        print(f"[*] Connected via {self.loaded_from}, context '{self.context_name}'.",
              file=sys.stderr)
        print("[*] Loading core resources...", file=sys.stderr)
        for svc in self.core.list_service_for_all_namespaces().items:
            self.services[(svc.metadata.namespace, svc.metadata.name)] = svc
        self.pods = self.core.list_pod_for_all_namespaces().items
        for d in self.apps.list_deployment_for_all_namespaces().items:
            self.deployments[(d.metadata.namespace, d.metadata.name)] = d
        for s in self.apps.list_stateful_set_for_all_namespaces().items:
            self.statefulsets[(s.metadata.namespace, s.metadata.name)] = s
        for d in self.apps.list_daemon_set_for_all_namespaces().items:
            self.daemonsets[(d.metadata.namespace, d.metadata.name)] = d
        for r in self.apps.list_replica_set_for_all_namespaces().items:
            self.replicasets[(r.metadata.namespace, r.metadata.name)] = r
        print(
            f"    services={len(self.services)}  pods={len(self.pods)}  "
            f"deployments={len(self.deployments)}",
            file=sys.stderr,
        )

        print("[*] Loading Istio resources...", file=sys.stderr)
        self.gateways = self._list_istio(NETWORKING_GROUP, NETWORKING_VERSIONS, "gateways")
        self.virtualservices = self._list_istio(NETWORKING_GROUP, NETWORKING_VERSIONS, "virtualservices")
        self.destinationrules = self._list_istio(NETWORKING_GROUP, NETWORKING_VERSIONS, "destinationrules")
        self.authpolicies = self._list_istio(SECURITY_GROUP, SECURITY_VERSIONS, "authorizationpolicies")
        self.requestauths = self._list_istio(SECURITY_GROUP, SECURITY_VERSIONS, "requestauthentications")
        self.peerauths = self._list_istio(SECURITY_GROUP, SECURITY_VERSIONS, "peerauthentications")
        print(
            f"    gateways={len(self.gateways)}  virtualservices={len(self.virtualservices)}  "
            f"destinationrules={len(self.destinationrules)}",
            file=sys.stderr,
        )
        print(
            f"    authorizationpolicies={len(self.authpolicies)}  "
            f"requestauthentications={len(self.requestauths)}  "
            f"peerauthentications={len(self.peerauths)}",
            file=sys.stderr,
        )

    def _list_istio(self, group: str, versions: list[str], plural: str) -> list[dict]:
        """Try the versions in order; first one that responds wins. Returns [] if the CRD isn't installed."""
        last_err = None
        for v in versions:
            try:
                r = self.custom.list_cluster_custom_object(group=group, version=v, plural=plural)
                return r.get("items", []) or []
            except ApiException as e:
                last_err = e
                if e.status in (404, 403):
                    continue
                raise
        if last_err is not None:
            print(f"[!] Skipping {group}/{plural}: {last_err.status} {last_err.reason}",
                  file=sys.stderr)
        return []


# ============================================================================
# Host / workload / policy resolvers
# ============================================================================

_SVC_DNS_SUFFIX = ".svc.cluster.local"


def host_variants(host: str, default_ns: str) -> set[str]:
    """Generate all equivalent forms of a Kubernetes service host string.

    Istio accepts short ('reviews'), namespace-qualified ('reviews.bookinfo'),
    or fully-qualified ('reviews.bookinfo.svc.cluster.local'). DRs and VSs
    may write the host in any of those forms, so we compare on the set of
    equivalents."""
    h = (host or "").strip()
    if not h:
        return set()
    if h.endswith(_SVC_DNS_SUFFIX):
        base = h[:-len(_SVC_DNS_SUFFIX)]
    else:
        base = h
    parts = base.split(".")
    out: set[str] = {h, base}
    if len(parts) == 1:
        name = parts[0]
        out.update({
            name,
            f"{name}.{default_ns}",
            f"{name}.{default_ns}{_SVC_DNS_SUFFIX}",
        })
    elif len(parts) == 2:
        name, ns = parts
        out.update({
            f"{name}.{ns}",
            f"{name}.{ns}{_SVC_DNS_SUFFIX}",
        })
    return out


def resolve_service(
    host: str, default_ns: str, services: dict[tuple[str, str], Any]
) -> Any | None:
    """Resolve an Istio destination.host to a V1Service object, or None."""
    h = (host or "").strip()
    if not h:
        return None
    if h.endswith(_SVC_DNS_SUFFIX):
        h = h[:-len(_SVC_DNS_SUFFIX)]
    parts = h.split(".")
    if len(parts) == 1:
        return services.get((default_ns, parts[0]))
    if len(parts) >= 2:
        return services.get((parts[1], parts[0]))
    return None


def pods_for_service(svc, pods: list) -> list:
    selector = (svc.spec.selector if svc and svc.spec else None) or {}
    if not selector:
        return []
    ns = svc.metadata.namespace
    out = []
    for p in pods:
        if p.metadata.namespace != ns:
            continue
        labels = p.metadata.labels or {}
        if all(labels.get(k) == v for k, v in selector.items()):
            out.append(p)
    return out


# Annotation key prefixes that GitOps tooling typically stamps onto managed
# resources. Anthos Config Sync (the GCP GitOps offering) writes the
# `configsync.gke.io/*` and `configmanagement.gke.io/*` families.
GITOPS_ANNOTATION_PREFIXES = (
    "configsync.gke.io/",
    "configmanagement.gke.io/",
    "config.k8s.io/",
    "deploy.cloud.google.com/",
    "clouddeploy.googleapis.com/",
    "argocd.argoproj.io/",
    "kustomize.toolkit.fluxcd.io/",
    "helm.toolkit.fluxcd.io/",
    "fluxcd.io/",
)

# Substrings that strongly suggest an annotation value is a git repo URL.
GIT_URL_HINTS = (
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "source.developers.google.com",   # Cloud Source Repositories
    "dev.azure.com",
    "visualstudio.com",
)

# Known label keys that carry GitOps lineage (managed-by, app names, etc.)
GITOPS_LABEL_PREFIXES = (
    "app.kubernetes.io/",
    "configsync.gke.io/",
)

# Sidecar / init container names that aren't the application itself.
ISTIO_CONTAINER_NAMES = {"istio-proxy", "istio-init", "istio-validation"}


def pod_images(pod) -> dict[str, list[dict[str, str]]]:
    """Return {'app': [...], 'sidecar': [...], 'init': [...]} where each entry
    is {'container': <name>, 'image': <full image ref>}."""
    out: dict[str, list[dict[str, str]]] = {"app": [], "sidecar": [], "init": []}
    spec = pod.spec
    for c in (getattr(spec, "containers", None) or []):
        bucket = "sidecar" if c.name in ISTIO_CONTAINER_NAMES else "app"
        out[bucket].append({"container": c.name, "image": c.image})
    for c in (getattr(spec, "init_containers", None) or []):
        bucket = "sidecar" if c.name in ISTIO_CONTAINER_NAMES else "init"
        out[bucket].append({"container": c.name, "image": c.image})
    return out


def _looks_like_repo_url(value: str) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if v.startswith("git@") or v.endswith(".git"):
        return True
    if v.startswith(("http://", "https://", "ssh://")) and any(h in v for h in GIT_URL_HINTS):
        return True
    return any(h in v for h in GIT_URL_HINTS)


def collect_gitops_metadata(
    pod_annotations: dict, pod_labels: dict,
    parent_annotations: dict | None, parent_labels: dict | None,
) -> dict[str, Any]:
    """Look for GitOps fingerprints on the pod and its owning controller.

    Anthos Config Sync stamps annotations onto the *managed* resource — usually
    the Deployment, not the Pod template. So we merge annotations from both
    sources (parent wins on conflicts) before scanning."""
    parent_annotations = parent_annotations or {}
    parent_labels = parent_labels or {}
    combined_annotations = {**(pod_annotations or {}), **parent_annotations}
    combined_labels = {**(pod_labels or {}), **parent_labels}

    matched_annotations: dict[str, str] = {}
    repo_url_candidates: list[tuple[str, str]] = []
    for k, v in combined_annotations.items():
        if any(k.startswith(p) for p in GITOPS_ANNOTATION_PREFIXES):
            matched_annotations[k] = v
        if isinstance(v, str) and _looks_like_repo_url(v):
            repo_url_candidates.append((k, v))

    matched_labels: dict[str, str] = {}
    for k, v in combined_labels.items():
        if any(k.startswith(p) for p in GITOPS_LABEL_PREFIXES):
            matched_labels[k] = v

    # Best-effort: pick a likely "primary" repo URL out of the candidates.
    primary_repo = ""
    for k, v in repo_url_candidates:
        if "source-repo" in k or "repo" in k.split("/")[-1]:
            primary_repo = v
            break
    if not primary_repo and repo_url_candidates:
        primary_repo = repo_url_candidates[0][1]

    managed_by = (
        matched_annotations.get("configsync.gke.io/manager")
        or matched_annotations.get("configmanagement.gke.io/managed")
        or matched_labels.get("app.kubernetes.io/managed-by")
        or ""
    )

    return {
        "managed_by": managed_by,
        "repo_url": primary_repo,
        "source_path": (
            matched_annotations.get("configsync.gke.io/source-path")
            or matched_annotations.get("configmanagement.gke.io/source-path")
            or ""
        ),
        "source_revision": (
            matched_annotations.get("configsync.gke.io/source-revision")
            or matched_annotations.get("argocd.argoproj.io/sync-revision")
            or ""
        ),
        "annotations": matched_annotations,
        "labels": matched_labels,
        "repo_url_candidates": repo_url_candidates,
    }


def workload_for_pod(pod, replicasets: dict) -> tuple[str, str] | None:
    """Walk pod → (ReplicaSet →) Deployment/StatefulSet/DaemonSet.

    Returns (kind, name) of the top-level controller, or None."""
    refs = pod.metadata.owner_references or []
    for ref in refs:
        if not getattr(ref, "controller", False):
            continue
        if ref.kind == "ReplicaSet":
            rs = replicasets.get((pod.metadata.namespace, ref.name))
            if rs and rs.metadata.owner_references:
                for rsr in rs.metadata.owner_references:
                    if getattr(rsr, "controller", False):
                        return (rsr.kind, rsr.name)
            return ("ReplicaSet", ref.name)
        return (ref.kind, ref.name)
    return None


def gateway_services(gw: dict, services: dict, pods: list) -> list[Any]:
    """Return Services whose selector picks pods that also match the
    Gateway's selector. These are the front-end Services (LB/NodePort) that
    expose the gateway."""
    gw_selector = (gw.get("spec") or {}).get("selector") or {}
    if not gw_selector:
        return []
    matching_pods = [
        p for p in pods
        if all((p.metadata.labels or {}).get(k) == v for k, v in gw_selector.items())
    ]
    if not matching_pods:
        return []
    out: list = []
    seen: set[tuple[str, str]] = set()
    for svc in services.values():
        svc_selector = (svc.spec.selector if svc.spec else None) or {}
        if not svc_selector:
            continue
        for p in matching_pods:
            if p.metadata.namespace != svc.metadata.namespace:
                continue
            labels = p.metadata.labels or {}
            if all(labels.get(k) == v for k, v in svc_selector.items()):
                key = (svc.metadata.namespace, svc.metadata.name)
                if key not in seen:
                    seen.add(key)
                    out.append(svc)
                break
    return out


def service_entry_points(svc) -> list[dict[str, Any]]:
    """Externally-reachable endpoints for a Service: LB ingress, externalIPs,
    nodePort hints, or cluster IP."""
    out: list[dict[str, Any]] = []
    status_lb = getattr(svc.status, "load_balancer", None) if svc.status else None
    if status_lb and status_lb.ingress:
        for ing in status_lb.ingress:
            if getattr(ing, "ip", None):
                out.append({"kind": "LoadBalancer IP", "value": ing.ip})
            if getattr(ing, "hostname", None):
                out.append({"kind": "LoadBalancer hostname", "value": ing.hostname})
    if getattr(svc.spec, "external_i_ps", None):
        for ip in svc.spec.external_i_ps:
            out.append({"kind": "externalIP", "value": ip})
    if not out:
        if svc.spec.type == "NodePort":
            ports = ", ".join(
                f"{p.port}->{p.node_port}/{p.protocol or 'TCP'}"
                for p in (svc.spec.ports or [])
                if getattr(p, "node_port", None)
            )
            out.append({"kind": "NodePort", "value": f"<any-node>:{{{ports}}}"})
        elif svc.spec.cluster_ip:
            out.append({"kind": "ClusterIP", "value": svc.spec.cluster_ip})
    return out


def vs_attached_to_gateway(vs: dict, gw_ns: str, gw_name: str) -> bool:
    """Does this VirtualService attach to the given Gateway?"""
    gw_list = (vs.get("spec") or {}).get("gateways") or []
    vs_ns = (vs.get("metadata") or {}).get("namespace") or ""
    for g in gw_list:
        if g == "mesh":
            continue
        if "/" in g:
            ns, name = g.split("/", 1)
        else:
            ns, name = vs_ns, g
        if ns == gw_ns and name == gw_name:
            return True
    return False


def drs_for_host(vs_host: str, vs_ns: str, drs: list[dict]) -> list[dict]:
    """Find DestinationRules whose host matches the given VS destination host."""
    targets = host_variants(vs_host, vs_ns)
    if not targets:
        return []
    out = []
    for dr in drs:
        dr_meta = dr.get("metadata") or {}
        dr_host = (dr.get("spec") or {}).get("host", "")
        dr_variants = host_variants(dr_host, dr_meta.get("namespace") or "")
        if targets & dr_variants:
            out.append(dr)
    return out


def dr_subset(dr: dict, subset: str | None) -> dict | None:
    if not subset:
        return None
    for s in (dr.get("spec") or {}).get("subsets") or []:
        if s.get("name") == subset:
            return s
    return None


# ---- Policy matching -------------------------------------------------------

def policy_scope(
    policy: dict, workload_ns: str, workload_labels: dict, root_ns: str
) -> str | None:
    """Return the scope ('mesh' / 'namespace' / 'workload') at which this
    policy targets the given workload, or None if it does not apply."""
    meta = policy.get("metadata") or {}
    pol_ns = meta.get("namespace")
    selector_mlabels = ((policy.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}

    # targetRef (newer attaching mechanism) — best-effort: only consider for
    # the same namespace; full Gateway API resolution is out of scope here.
    target_ref = (policy.get("spec") or {}).get("targetRef")
    if target_ref:
        # We can't easily tell from labels alone — flag as applying when
        # namespace matches and let the reader inspect the rule.
        return "workload" if pol_ns == workload_ns else None

    if pol_ns == root_ns and not selector_mlabels:
        return "mesh"
    if pol_ns == workload_ns and not selector_mlabels:
        return "namespace"
    if selector_mlabels and pol_ns == workload_ns:
        if all(workload_labels.get(k) == v for k, v in selector_mlabels.items()):
            return "workload"
    return None


def matched_policies(
    policies: list[dict], workload_ns: str, workload_labels: dict, root_ns: str
) -> list[dict]:
    """Return a list of {policy, scope} for every policy that applies to the
    given workload, sorted from broadest to narrowest scope."""
    result = []
    for p in policies:
        scope = policy_scope(p, workload_ns, workload_labels, root_ns)
        if scope:
            result.append({"policy": p, "scope": scope})
    rank = {"mesh": 0, "namespace": 1, "workload": 2}
    result.sort(key=lambda x: rank.get(x["scope"], 9))
    return result


def authpolicy_rule_applies_to_path(rule: dict, vs_path: str, vs_match_kind: str) -> bool:
    """Decide whether an AuthorizationPolicy `rule` applies to a VS path.

    Returns True if the rule has no path constraints OR if any of its
    `to.operation.paths` entries match the VS path. VS paths come in three
    flavours (exact / prefix / regex); we glob-match against a representative
    path:
       exact  → that exact path
       prefix → that prefix + '*'
       regex  → True (rule may or may not apply; we can't fully decide)
    """
    to_list = rule.get("to") or []
    if not to_list:
        return True
    if vs_match_kind == "regex":
        return True
    representative = vs_path if vs_match_kind == "exact" else vs_path.rstrip("/") + "/*"
    any_path_constraint = False
    for to in to_list:
        op = to.get("operation") or {}
        paths = op.get("paths") or []
        not_paths = op.get("notPaths") or []
        if not paths and not not_paths:
            return True
        any_path_constraint = True
        if any(fnmatch.fnmatchcase(vs_path, pat) for pat in paths):
            # Confirm not excluded
            if not any(fnmatch.fnmatchcase(vs_path, npat) for npat in not_paths):
                return True
        # Also consider the prefix-representative form
        if vs_match_kind == "prefix" and any(
            fnmatch.fnmatchcase(representative, pat) for pat in paths
        ):
            return True
    return not any_path_constraint


# ============================================================================
# Build the report data tree
# ============================================================================

def vs_match_kinds(match_block: dict) -> list[tuple[str, str]]:
    """Extract (kind, value) path matchers from one VS match block."""
    uri = match_block.get("uri") or {}
    out = []
    for kind in ("exact", "prefix", "regex"):
        if uri.get(kind):
            out.append((kind, uri[kind]))
    return out


def collect_route_destination(
    inspector: ClusterInspector,
    dest: dict,
    vs_namespace: str,
    vs_match_specs: list[tuple[str, str]],
) -> dict[str, Any]:
    """Resolve one VS route destination to its workload(s) + policies + DR."""
    host = (dest.get("destination") or {}).get("host", "")
    subset = (dest.get("destination") or {}).get("subset")
    port = ((dest.get("destination") or {}).get("port") or {}).get("number")
    weight = dest.get("weight")

    svc = resolve_service(host, vs_namespace, inspector.services)
    workloads: list[dict[str, Any]] = []
    seen_workloads: set[tuple[str, str, str]] = set()
    matched_pods: list = []

    if svc is not None:
        matched_pods = pods_for_service(svc, inspector.pods)
        for pod in matched_pods:
            wl = workload_for_pod(pod, inspector.replicasets)
            if not wl:
                continue
            kind, name = wl
            ns = pod.metadata.namespace
            key = (kind, name, ns)
            if key in seen_workloads:
                continue
            seen_workloads.add(key)

            # Container images (separated app / sidecar / init).
            images = pod_images(pod)

            # GitOps lineage: pod metadata + the controller's metadata together.
            parent_obj = None
            if kind == "Deployment":
                parent_obj = inspector.deployments.get((ns, name))
            elif kind == "StatefulSet":
                parent_obj = inspector.statefulsets.get((ns, name))
            elif kind == "DaemonSet":
                parent_obj = inspector.daemonsets.get((ns, name))
            parent_annotations = (
                parent_obj.metadata.annotations or {} if parent_obj else {}
            )
            parent_labels = (
                parent_obj.metadata.labels or {} if parent_obj else {}
            )
            gitops = collect_gitops_metadata(
                pod.metadata.annotations or {},
                pod.metadata.labels or {},
                parent_annotations,
                parent_labels,
            )

            workloads.append({
                "kind": kind,
                "name": name,
                "namespace": ns,
                "sample_pod": pod.metadata.name,
                "labels": dict(pod.metadata.labels or {}),
                "images": images,
                "gitops": gitops,
            })

    # Per-workload policy + DR + path-rule resolution
    workload_blocks: list[dict[str, Any]] = []
    for wl in workloads:
        ns = wl["namespace"]
        labels = wl["labels"]
        auth_matches = matched_policies(
            inspector.authpolicies, ns, labels, inspector.root_ns
        )
        req_matches = matched_policies(
            inspector.requestauths, ns, labels, inspector.root_ns
        )
        peer_matches = matched_policies(
            inspector.peerauths, ns, labels, inspector.root_ns
        )

        # Per-path applicability for AuthorizationPolicies
        ap_blocks = []
        for m in auth_matches:
            pol = m["policy"]
            rules = (pol.get("spec") or {}).get("rules") or []
            per_path = []
            for kind, value in vs_match_specs:
                rule_hits = [
                    i for i, r in enumerate(rules)
                    if authpolicy_rule_applies_to_path(r, value, kind)
                ]
                per_path.append({
                    "match_kind": kind,
                    "match_value": value,
                    "rule_indices": rule_hits,
                    "applies": bool(rule_hits) or not rules,
                })
            ap_blocks.append({
                "scope": m["scope"],
                "policy": pol,
                "per_path": per_path,
            })

        workload_blocks.append({
            "workload": wl,
            "authorization_policies": ap_blocks,
            "request_authentications": req_matches,
            "peer_authentications": peer_matches,
        })

    # DestinationRules apply to the host (subset narrows it)
    drs = drs_for_host(host, vs_namespace, inspector.destinationrules)
    dr_blocks = []
    for dr in drs:
        subset_block = dr_subset(dr, subset) if subset else None
        dr_blocks.append({
            "dr": dr,
            "applied_subset": subset_block,
        })

    return {
        "host": host,
        "subset": subset,
        "port": port,
        "weight": weight,
        "service": (
            {"namespace": svc.metadata.namespace, "name": svc.metadata.name,
             "type": svc.spec.type, "cluster_ip": svc.spec.cluster_ip}
            if svc is not None else None
        ),
        "workloads": workload_blocks,
        "destination_rules": dr_blocks,
    }


def build_report(inspector: ClusterInspector) -> list[dict[str, Any]]:
    """Top-level: iterate Gateways → entry points → VSs → routes → destinations."""
    report: list[dict[str, Any]] = []
    for gw in inspector.gateways:
        meta = gw.get("metadata") or {}
        spec = gw.get("spec") or {}
        gw_ns = meta.get("namespace", "")
        gw_name = meta.get("name", "")

        # Front-end services (where ingress traffic lands) and their IPs
        front_svcs = gateway_services(gw, inspector.services, inspector.pods)
        entry_points = []
        for svc in front_svcs:
            for ep in service_entry_points(svc):
                entry_points.append({
                    "service": f"{svc.metadata.namespace}/{svc.metadata.name}",
                    "kind": ep["kind"],
                    "value": ep["value"],
                })

        # The gateway's `servers` list — port + hosts + TLS
        servers = []
        for s in spec.get("servers") or []:
            port = s.get("port") or {}
            tls = s.get("tls") or {}
            servers.append({
                "port_number": port.get("number"),
                "port_name": port.get("name"),
                "port_protocol": port.get("protocol"),
                "hosts": s.get("hosts") or [],
                "tls_mode": tls.get("mode"),
                "tls_credential": tls.get("credentialName"),
                "tls_min_protocol_version": tls.get("minProtocolVersion"),
            })

        # Attached VirtualServices
        attached_vs = [
            vs for vs in inspector.virtualservices
            if vs_attached_to_gateway(vs, gw_ns, gw_name)
        ]
        vs_blocks = []
        for vs in attached_vs:
            vs_meta = vs.get("metadata") or {}
            vs_spec = vs.get("spec") or {}
            vs_ns = vs_meta.get("namespace", "")
            http_routes = []
            for http_idx, route in enumerate(vs_spec.get("http") or []):
                # Match blocks: each route can have multiple matches; flatten matchers.
                match_specs: list[tuple[str, str]] = []
                match_summaries: list[str] = []
                for m in route.get("match") or []:
                    matchers = vs_match_kinds(m)
                    if not matchers:
                        match_summaries.append("(unconstrained)")
                    for kind, value in matchers:
                        match_specs.append((kind, value))
                        method = (m.get("method") or {}).get("exact")
                        extras = []
                        if method:
                            extras.append(f"method={method}")
                        for h_name, h_match in (m.get("headers") or {}).items():
                            for hk, hv in (h_match or {}).items():
                                extras.append(f"hdr:{h_name} {hk}={hv}")
                        if (m.get("authority") or {}).get("exact"):
                            extras.append(f"authority={m['authority']['exact']}")
                        suffix = f"  [{', '.join(extras)}]" if extras else ""
                        match_summaries.append(f"{kind} {value}{suffix}")
                if not match_specs:
                    # No URI match — typically catch-all '/'
                    match_specs = [("prefix", "/")]
                    if not match_summaries:
                        match_summaries.append("(unconstrained → prefix /)")

                # Destinations
                dests = route.get("route") or []
                if not dests and route.get("redirect"):
                    dests = [{"destination": {"host": "(redirect)"},
                              "redirect": route["redirect"]}]
                if not dests and route.get("rewrite"):
                    pass
                dest_blocks = [
                    collect_route_destination(inspector, d, vs_ns, match_specs)
                    for d in dests
                ]
                http_routes.append({
                    "name": route.get("name") or f"route[{http_idx}]",
                    "match_summaries": match_summaries,
                    "match_specs": match_specs,
                    "destinations": dest_blocks,
                    "rewrite": route.get("rewrite"),
                    "redirect": route.get("redirect"),
                    "timeout": route.get("timeout"),
                    "retries": route.get("retries"),
                })
            vs_blocks.append({
                "namespace": vs_ns,
                "name": vs_meta.get("name", ""),
                "hosts": vs_spec.get("hosts") or [],
                "http_routes": http_routes,
            })

        report.append({
            "namespace": gw_ns,
            "name": gw_name,
            "selector": spec.get("selector") or {},
            "entry_points": entry_points,
            "servers": servers,
            "virtualservices": vs_blocks,
        })
    return report


# ============================================================================
# HTML rendering
# ============================================================================

def esc(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def pill(text: str, cls: str = "") -> str:
    return f'<span class="pill {cls}">{esc(text)}</span>'


def section(level: int, title_html: str, body_html: str, css_class: str = "") -> str:
    """Render a collapsible <details> section. All headers are minimized by
    default; the user can use the Expand-all toolbar to open them."""
    cls = f' class="{css_class}"' if css_class else ""
    return (
        f'<details{cls}>'
        f'<summary><h{level}>{title_html}</h{level}></summary>'
        f'<div class="section-body">{body_html}</div>'
        f'</details>'
    )


def render_images(images: dict[str, list[dict[str, str]]]) -> str:
    rows = []
    for bucket, label in (("app", "App"), ("init", "Init"), ("sidecar", "Sidecar")):
        items = images.get(bucket) or []
        if not items:
            continue
        cells = "<br>".join(
            f'<code>{esc(it["container"])}</code> → <code>{esc(it["image"])}</code>'
            for it in items
        )
        rows.append(f"<tr><th>{label}</th><td>{cells}</td></tr>")
    if not rows:
        return '<div class="muted">No container images found on the sample pod.</div>'
    return f'<table class="kv">{"".join(rows)}</table>'


def render_gitops(g: dict[str, Any]) -> str:
    if not g or (not g["managed_by"] and not g["repo_url"]
                 and not g["annotations"] and not g["labels"]):
        return ('<div class="muted">No GitOps fingerprints found on the pod or its '
                'controller — not deployed via a recognized GitOps tool.</div>')

    rows = []
    if g["managed_by"]:
        rows.append(f"<tr><th>Managed by</th><td><code>{esc(g['managed_by'])}</code></td></tr>")
    if g["repo_url"]:
        rows.append(
            f'<tr><th>Source repo</th>'
            f'<td><a href="{esc(g["repo_url"])}" target="_blank" rel="noopener">'
            f'<code>{esc(g["repo_url"])}</code></a></td></tr>'
        )
    if g["source_path"]:
        rows.append(f"<tr><th>Path in repo</th><td><code>{esc(g['source_path'])}</code></td></tr>")
    if g["source_revision"]:
        rows.append(f"<tr><th>Revision</th><td><code>{esc(g['source_revision'])}</code></td></tr>")

    # Other repo-shaped values we found but couldn't classify as the "primary"
    extras = [(k, v) for (k, v) in g["repo_url_candidates"] if v != g["repo_url"]]
    if extras:
        extra_html = "<br>".join(
            f'<code>{esc(k)}</code>: <code>{esc(v)}</code>' for k, v in extras
        )
        rows.append(f"<tr><th>Other repo-like values</th><td>{extra_html}</td></tr>")

    body = f'<table class="kv">{"".join(rows)}</table>' if rows else ""

    # Full annotation dump (always closed) so the user can verify lineage
    extras_html: list[str] = []
    if g["annotations"]:
        ann = "<br>".join(
            f'<code>{esc(k)}</code>: <code>{esc(v)}</code>' for k, v in g["annotations"].items()
        )
        extras_html.append(
            f'<details><summary>GitOps annotations ({len(g["annotations"])})</summary>'
            f'<div class="kv-block">{ann}</div></details>'
        )
    if g["labels"]:
        lab = "<br>".join(
            f'<code>{esc(k)}</code>: <code>{esc(v)}</code>' for k, v in g["labels"].items()
        )
        extras_html.append(
            f'<details><summary>GitOps labels ({len(g["labels"])})</summary>'
            f'<div class="kv-block">{lab}</div></details>'
        )

    return body + "".join(extras_html)


def render_servers(servers: list[dict]) -> str:
    if not servers:
        return '<div class="muted">No `servers` configured on this Gateway.</div>'
    rows = []
    for s in servers:
        port = f'{s["port_protocol"] or "?"}/{s["port_number"] or "?"}'
        if s["port_name"]:
            port += f' <span class="muted">({s["port_name"]})</span>'
        hosts = " ".join(pill(h) for h in s["hosts"])
        tls_bits = []
        if s["tls_mode"]:
            tls_bits.append(f'mode=<code>{esc(s["tls_mode"])}</code>')
        if s["tls_credential"]:
            tls_bits.append(f'credential=<code>{esc(s["tls_credential"])}</code>')
        if s["tls_min_protocol_version"]:
            tls_bits.append(f'min=<code>{esc(s["tls_min_protocol_version"])}</code>')
        tls = " ".join(tls_bits) or '<span class="muted">no TLS</span>'
        rows.append(
            f"<tr><td>{port}</td><td>{hosts}</td><td>{tls}</td></tr>"
        )
    return (
        '<table class="flows"><tr><th>Port</th><th>Hosts</th><th>TLS</th></tr>'
        + "".join(rows)
        + "</table>"
    )


def render_entry_points(entry_points: list[dict]) -> str:
    if not entry_points:
        return '<div class="muted">No front-end Service found — Gateway selector matched no Service.</div>'
    rows = []
    for ep in entry_points:
        rows.append(
            f"<tr><td>{esc(ep['kind'])}</td>"
            f"<td><code>{esc(ep['value'])}</code></td>"
            f"<td><code>{esc(ep['service'])}</code></td></tr>"
        )
    return (
        '<table class="flows"><tr><th>Kind</th><th>Value</th><th>From service</th></tr>'
        + "".join(rows)
        + "</table>"
    )


def render_dr(dr_block: dict) -> str:
    dr = dr_block["dr"]
    meta = dr.get("metadata") or {}
    spec = dr.get("spec") or {}
    name = f'{meta.get("namespace","")}/{meta.get("name","")}'
    tp = spec.get("trafficPolicy") or {}
    rows = [f"<tr><th>DestinationRule</th><td><code>{esc(name)}</code></td></tr>",
            f"<tr><th>Host</th><td><code>{esc(spec.get('host',''))}</code></td></tr>"]
    if tp.get("loadBalancer"):
        rows.append(
            f"<tr><th>Load balancer</th><td><code>{esc(tp['loadBalancer'])}</code></td></tr>"
        )
    if tp.get("connectionPool"):
        rows.append(
            f"<tr><th>Connection pool</th><td><code>{esc(tp['connectionPool'])}</code></td></tr>"
        )
    if tp.get("outlierDetection"):
        rows.append(
            f"<tr><th>Outlier detection</th><td><code>{esc(tp['outlierDetection'])}</code></td></tr>"
        )
    tls = tp.get("tls") or {}
    if tls:
        rows.append(
            f"<tr><th>mTLS</th><td>mode=<code>{esc(tls.get('mode'))}</code></td></tr>"
        )
    if spec.get("subsets"):
        names = ", ".join(s.get("name", "") for s in spec["subsets"])
        rows.append(f"<tr><th>Subsets</th><td>{esc(names)}</td></tr>")
    if dr_block.get("applied_subset"):
        s = dr_block["applied_subset"]
        rows.append(
            f"<tr><th>Applied subset</th>"
            f"<td><code>{esc(s.get('name'))}</code> "
            f"labels={esc(s.get('labels') or {})}</td></tr>"
        )
    return f'<div class="card subcard"><table class="kv">{"".join(rows)}</table></div>'


def render_authpolicy_block(ap_block: dict) -> str:
    pol = ap_block["policy"]
    meta = pol.get("metadata") or {}
    spec = pol.get("spec") or {}
    name = f'{meta.get("namespace","")}/{meta.get("name","")}'
    action = spec.get("action") or "ALLOW"
    rules = spec.get("rules") or []
    scope_pill = pill("scope:" + ap_block["scope"], "scope-" + ap_block["scope"])
    action_pill = pill(action, "action-" + action.lower())
    rows = [
        f"<tr><th>Policy</th><td><code>{esc(name)}</code> "
        f"{action_pill} {scope_pill}</td></tr>",
    ]
    selector = (spec.get("selector") or {}).get("matchLabels") or {}
    if selector:
        rows.append(
            f"<tr><th>Selector</th><td><code>{esc(selector)}</code></td></tr>"
        )
    rows.append(f"<tr><th>Rules</th><td>{len(rules)} rule(s)</td></tr>")
    for pp in ap_block["per_path"]:
        verdict = (
            f'<span class="pill action-allow">applies (rule {",".join(map(str, pp["rule_indices"]))})</span>'
            if pp["applies"]
            else '<span class="pill action-deny">no matching rule</span>'
        )
        rows.append(
            f"<tr><th>Path <code>{esc(pp['match_kind'])} {esc(pp['match_value'])}</code></th>"
            f"<td>{verdict}</td></tr>"
        )
    # Rule details collapsible
    rule_details = []
    for i, r in enumerate(rules):
        bits = []
        if r.get("from"):
            bits.append(f'from=<code>{esc(r["from"])}</code>')
        if r.get("to"):
            bits.append(f'to=<code>{esc(r["to"])}</code>')
        if r.get("when"):
            bits.append(f'when=<code>{esc(r["when"])}</code>')
        rule_details.append(f"<div>[{i}] {' '.join(bits) or '(empty rule)'}</div>")
    body = (
        f'<table class="kv">{"".join(rows)}</table>'
        + (f'<details><summary>Rule bodies</summary>{"".join(rule_details)}</details>'
           if rules else "")
    )
    return f'<div class="card subcard">{body}</div>'


def render_request_auth(req_match: dict) -> str:
    p = req_match["policy"]
    meta = p.get("metadata") or {}
    spec = p.get("spec") or {}
    rules = spec.get("jwtRules") or []
    name = f'{meta.get("namespace","")}/{meta.get("name","")}'
    scope_pill = pill("scope:" + req_match["scope"], "scope-" + req_match["scope"])
    inner = [
        f"<tr><th>Policy</th><td><code>{esc(name)}</code> {scope_pill}</td></tr>"
    ]
    for i, r in enumerate(rules):
        inner.append(
            f"<tr><th>JWT rule [{i}]</th><td>"
            f"issuer=<code>{esc(r.get('issuer'))}</code> "
            f"audiences=<code>{esc(r.get('audiences') or [])}</code> "
            f"jwksUri=<code>{esc(r.get('jwksUri') or r.get('jwks_uri') or '')}</code>"
            f"</td></tr>"
        )
    return f'<div class="card subcard"><table class="kv">{"".join(inner)}</table></div>'


def render_peer_auth(peer_match: dict) -> str:
    p = peer_match["policy"]
    meta = p.get("metadata") or {}
    spec = p.get("spec") or {}
    name = f'{meta.get("namespace","")}/{meta.get("name","")}'
    mtls = (spec.get("mtls") or {}).get("mode")
    port_mtls = spec.get("portLevelMtls") or {}
    scope_pill = pill("scope:" + peer_match["scope"], "scope-" + peer_match["scope"])
    rows = [
        f"<tr><th>Policy</th><td><code>{esc(name)}</code> {scope_pill}</td></tr>",
        f"<tr><th>mTLS mode</th><td><code>{esc(mtls or '—')}</code></td></tr>",
    ]
    if port_mtls:
        rows.append(
            f"<tr><th>Per-port</th><td><code>{esc(port_mtls)}</code></td></tr>"
        )
    return f'<div class="card subcard"><table class="kv">{"".join(rows)}</table></div>'


def render_workload_block(wb: dict) -> str:
    wl = wb["workload"]
    title = (
        f'Workload: <code>{esc(wl["kind"])}/{esc(wl["namespace"])}/{esc(wl["name"])}</code>'
    )
    parts = [
        '<table class="kv">'
        f'<tr><th>Sample pod</th><td><code>{esc(wl["sample_pod"])}</code></td></tr>'
        f'<tr><th>Pod labels</th><td><code>{esc(wl["labels"])}</code></td></tr>'
        '</table>'
    ]
    parts.append(section(5, "Images", render_images(wl.get("images") or {})))
    parts.append(section(5, "GitOps source", render_gitops(wl.get("gitops") or {})))

    if wb["authorization_policies"]:
        body = "".join(render_authpolicy_block(ap) for ap in wb["authorization_policies"])
    else:
        body = ('<div class="muted">No AuthorizationPolicy targets this workload — '
                'traffic is allowed by default.</div>')
    parts.append(section(5, f"AuthorizationPolicies ({len(wb['authorization_policies'])})", body))

    if wb["request_authentications"]:
        body = "".join(render_request_auth(ra) for ra in wb["request_authentications"])
    else:
        body = ('<div class="muted">No RequestAuthentication targets this workload — '
                'requests are not validated against any JWT issuer.</div>')
    parts.append(section(5, f"RequestAuthentications ({len(wb['request_authentications'])})", body))

    if wb["peer_authentications"]:
        body = "".join(render_peer_auth(pa) for pa in wb["peer_authentications"])
    else:
        body = ('<div class="muted">No PeerAuthentication targets this workload — '
                'mesh default applies.</div>')
    parts.append(section(5, f"PeerAuthentications ({len(wb['peer_authentications'])})", body))

    return section(4, title, "".join(parts), css_class="workload")


def render_destination(dest: dict) -> str:
    bits = [f'host=<code>{esc(dest["host"])}</code>']
    if dest["subset"]:
        bits.append(f'subset=<code>{esc(dest["subset"])}</code>')
    if dest["port"]:
        bits.append(f'port=<code>{esc(dest["port"])}</code>')
    if dest["weight"] is not None:
        bits.append(f'weight=<code>{esc(dest["weight"])}</code>')
    title = f'Destination: {" ".join(bits)}'

    body_parts: list[str] = []
    if dest["service"]:
        s = dest["service"]
        body_parts.append(
            f'<table class="kv">'
            f'<tr><th>Service</th><td><code>{esc(s["namespace"])}/{esc(s["name"])}</code>'
            f' ({esc(s["type"])}, ClusterIP <code>{esc(s["cluster_ip"])}</code>)</td></tr>'
            f"</table>"
        )
    else:
        body_parts.append('<div class="muted">No matching Service found for this host.</div>')

    if not dest["workloads"]:
        body_parts.append('<div class="muted">No pods currently match the Service selector.</div>')
    for wb in dest["workloads"]:
        body_parts.append(render_workload_block(wb))

    if dest["destination_rules"]:
        body = "".join(render_dr(drb) for drb in dest["destination_rules"])
    else:
        body = '<div class="muted">No DestinationRule matches this host.</div>'
    body_parts.append(section(5, f"DestinationRules ({len(dest['destination_rules'])})", body))

    return section(4, title, "".join(body_parts), css_class="destination")


def render_route(route: dict) -> str:
    title_paths = ", ".join(f"<code>{esc(m)}</code>" for m in route["match_summaries"])
    title = f'Route: <code>{esc(route["name"])}</code> · paths: {title_paths}'
    rows = []
    rows.append(
        f'<tr><th>Path matches</th>'
        f'<td>{"<br>".join(f"<code>{esc(m)}</code>" for m in route["match_summaries"])}</td></tr>'
    )
    if route.get("rewrite"):
        rows.append(f'<tr><th>Rewrite</th><td><code>{esc(route["rewrite"])}</code></td></tr>')
    if route.get("redirect"):
        rows.append(f'<tr><th>Redirect</th><td><code>{esc(route["redirect"])}</code></td></tr>')
    if route.get("timeout"):
        rows.append(f'<tr><th>Timeout</th><td><code>{esc(route["timeout"])}</code></td></tr>')
    if route.get("retries"):
        rows.append(f'<tr><th>Retries</th><td><code>{esc(route["retries"])}</code></td></tr>')
    body = f'<table class="kv">{"".join(rows)}</table>'
    body += "".join(render_destination(d) for d in route["destinations"])
    return section(4, title, body, css_class="route")


def render_virtualservice(vs: dict) -> str:
    title = (
        f'VirtualService: <code>{esc(vs["namespace"])}/{esc(vs["name"])}</code>'
        f' · {len(vs["http_routes"])} route(s)'
    )
    parts: list[str] = []
    if vs["hosts"]:
        parts.append(
            f'<table class="kv"><tr><th>Hosts</th>'
            f'<td>{" ".join(pill(h) for h in vs["hosts"])}</td></tr></table>'
        )
    if not vs["http_routes"]:
        parts.append('<div class="muted">No HTTP routes defined (only TCP/TLS).</div>')
    for route in vs["http_routes"]:
        parts.append(render_route(route))
    return section(3, title, "".join(parts), css_class="virtualservice")


CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
     margin:0;padding:24px;background:#f5f7fa;color:#1f2937;line-height:1.5}
h1{margin:0 0 4px;font-size:22px}
.meta{color:#6b7280;font-size:13px;margin-bottom:14px}
.controls{margin:0 0 18px;display:flex;gap:8px;flex-wrap:wrap}
.controls button{font-size:12px;padding:6px 12px;border:1px solid #d1d5db;
                 background:#fff;border-radius:6px;cursor:pointer;color:#374151}
.controls button:hover{background:#f3f4f6}

/* All section headers are <details><summary><hN>…</hN></summary>… so the
   document is a tree of collapsibles. Every level is closed by default. */
details{margin:6px 0}
details > summary{cursor:pointer;list-style:none;user-select:none;
                  padding:6px 10px;border-radius:5px}
details > summary::-webkit-details-marker{display:none}
details > summary::before{content:'▸';display:inline-block;width:14px;
                          color:#9ca3af;font-size:11px;transition:transform .1s}
details[open] > summary::before{content:'▾'}
details > summary > h2,
details > summary > h3,
details > summary > h4,
details > summary > h5{display:inline;margin:0;font-weight:600}
details > summary > h2{font-size:16px;color:#111827}
details > summary > h3{font-size:14px;color:#374151}
details > summary > h4{font-size:13px;color:#374151}
details > summary > h5{font-size:12px;color:#4b5563;text-transform:uppercase;
                       letter-spacing:.05em}
.section-body{padding:6px 10px 6px 24px}

/* Top-level Gateway card */
.app{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
     margin-bottom:14px;overflow:hidden}
.app > summary{padding:12px 16px;background:#f9fafb;font-weight:600}
.app-body{padding:14px 16px}

/* Hierarchy hints — colored left bars at each nesting level */
.virtualservice > .section-body{border-left:3px solid #6366f1;padding-left:14px}
.route > .section-body{border-left:3px solid #10b981;padding-left:14px}
.destination > .section-body{border-left:3px solid #f59e0b;padding-left:14px}
.workload > .section-body{border-left:3px solid #ec4899;padding-left:14px}

.card{background:#fff;border:1px solid #e5e7eb;border-radius:6px;
      padding:10px 12px;margin:8px 0}
.subcard{background:#fafafa}
table.kv{border-collapse:collapse;width:100%;margin-top:6px;font-size:13px}
table.kv th{text-align:left;font-weight:600;padding:5px 10px 5px 0;
            color:#374151;vertical-align:top;white-space:nowrap;width:170px}
table.kv td{padding:5px 0;vertical-align:top;word-break:break-word}
table.flows{border-collapse:collapse;width:100%;margin-top:8px;font-size:13px}
table.flows th,table.flows td{padding:6px 8px;border-bottom:1px solid #f1f5f9;
                               text-align:left;vertical-align:top}
table.flows th{background:#f9fafb;font-weight:600;font-size:12px}
code{background:#f3f4f6;border-radius:3px;padding:1px 5px;font-size:12px;
     font-family:ui-monospace,'SF Mono',Menlo,Consolas,monospace;word-break:break-word}
.kv-block{font-size:12px;line-height:1.6;padding:6px 0}
.pill{display:inline-block;background:#eef2ff;color:#3730a3;
      font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;
      padding:2px 7px;border-radius:10px;margin:1px 2px}
.pill.action-allow{background:#dcfce7;color:#166534}
.pill.action-deny{background:#fee2e2;color:#991b1b}
.pill.action-audit{background:#fef3c7;color:#92400e}
.pill.action-custom{background:#dbeafe;color:#1e3a8a}
.pill.scope-mesh{background:#fef3c7;color:#92400e}
.pill.scope-namespace{background:#dbeafe;color:#1e3a8a}
.pill.scope-workload{background:#e0e7ff;color:#3730a3}
.muted{color:#9ca3af;font-style:italic;font-size:12px}
.toc{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
     padding:14px 18px;margin-bottom:18px;font-size:13px}
.toc a{color:#4f46e5;text-decoration:none;margin-right:14px;
       display:inline-block;margin-bottom:4px}
.toc a:hover{text-decoration:underline}
"""

TOOLBAR_JS = """
<script>
function _setAllDetails(open){
  document.querySelectorAll('details').forEach(function(d){ d.open = open; });
}
</script>
<div class="controls">
  <button onclick="_setAllDetails(true)">Expand all</button>
  <button onclick="_setAllDetails(false)">Collapse all</button>
</div>
"""


def render_html(context_name: str, report: list[dict]) -> str:
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        f"<title>Istio Inspection — {esc(context_name)}</title>",
        f"<style>{CSS}</style></head><body>",
        "<h1>Istio Inspection Report</h1>",
        (
            f"<div class='meta'>Context: <code>{esc(context_name)}</code> · "
            f"Gateways: {len(report)} · "
            f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}</div>"
        ),
        TOOLBAR_JS,
    ]

    # TOC
    parts.append("<div class='toc'><strong>Gateways:</strong><br>")
    for g in report:
        anchor = f"{g['namespace']}--{g['name']}".replace("/", "-")
        parts.append(f"<a href='#gw-{esc(anchor)}'>{esc(g['namespace'])}/{esc(g['name'])}</a>")
    parts.append("</div>")

    for g in report:
        anchor = f"{g['namespace']}--{g['name']}".replace("/", "-")
        parts.append(
            f"<details class='app' id='gw-{esc(anchor)}'>"
            f"<summary><h2>Gateway: {esc(g['namespace'])}/{esc(g['name'])}</h2></summary>"
            f"<div class='app-body'>"
        )

        # Selector
        if g["selector"]:
            parts.append(
                f"<table class='kv'><tr><th>Selector</th>"
                f"<td><code>{esc(g['selector'])}</code></td></tr></table>"
            )

        parts.append(section(3, "Entry points", render_entry_points(g["entry_points"])))
        parts.append(section(3, "Servers", render_servers(g["servers"])))

        if not g["virtualservices"]:
            vs_body = '<div class="muted">No VirtualService attaches to this Gateway.</div>'
        else:
            vs_body = "".join(render_virtualservice(vs) for vs in g["virtualservices"])
        parts.append(section(3, f"VirtualServices attached ({len(g['virtualservices'])})", vs_body))

        parts.append("</div></details>")

    parts.append("</body></html>")
    return "\n".join(parts)


# ============================================================================
# main
# ============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--kubeconfig", default=DEFAULT_KUBECONFIG,
                        help="Path to kubeconfig (default: $KUBECONFIG or ~/.kube/config).")
    parser.add_argument("--context", default=DEFAULT_CONTEXT,
                        help="kubeconfig context (default: current-context).")
    parser.add_argument("--root-namespace", default=ISTIO_ROOT_NAMESPACE,
                        help="Mesh-wide policy namespace (default: istio-system).")
    parser.add_argument("--output", "-o", default=None,
                        help="HTML report output path. Default: <context>-<YYYY-MM-DD>.html")
    args = parser.parse_args()

    inspector = ClusterInspector(
        kubeconfig=args.kubeconfig,
        context=args.context,
        root_ns=args.root_namespace,
    )
    inspector.load_all()

    print("[*] Building report...", file=sys.stderr)
    report = build_report(inspector)

    if args.output:
        output_path = args.output
    else:
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in inspector.context_name)
        output_path = f"{safe}-{datetime.now().strftime('%Y-%m-%d')}.html"

    html_out = render_html(inspector.context_name, report)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_out)
    print(f"[*] Wrote {output_path} ({len(html_out):,} bytes).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
