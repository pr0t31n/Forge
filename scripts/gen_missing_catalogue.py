#!/usr/bin/env python3
"""Scaffold findings_catalogue.json entries for any catalogue_id that forge.py
emits via finding(..., data={"catalogue_id": "FORGE-..."}) but that the curated
catalogue does not yet document.

The catalogue (schema_version/tool/entries) is a CURATED reference library, NOT
generated from code, so this script only ADDS missing ids — it never rewrites or
removes an existing, curated entry. Fields the finding() call carries (title,
severity->risk, description, data.remediation) are copied in; richer compliance
mappings are left empty for later curation.

  python3 scripts/gen_missing_catalogue.py          # add missing entries
  python3 scripts/gen_missing_catalogue.py --check   # exit 1 if any id is missing
"""
import ast, json, sys, os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAT = os.path.join(REPO, "findings_catalogue.json")
SRC = os.path.join(REPO, "forge.py")

SCHEMA_KEYS = ["id", "title", "aliases", "source_tools", "risk", "description", "impact",
    "cwe", "cve_examples", "cvss_v3_base", "cvss_vector", "nessus_plugin_ids", "qualys_qids",
    "owasp_web", "owasp_api", "nist_csf2", "nist_800_53", "nist_800_171", "pci_dss_4",
    "iso_27001", "iso_27002", "soc2", "hitrust", "gdpr", "mitre_attack", "searchsploit_terms",
    "metasploit_modules", "kev", "remediation_brief", "remediation_component",
    "remediation_category", "remediation_effort", "validation_tools"]


def _lit(node):
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name):
                parts.append("{" + v.value.id + "}")
            else:
                parts.append("{…}")
        return "".join(parts)
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_lit(e) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {_lit(k): _lit(v) for k, v in zip(node.keys, node.values)}
    return None


def extract_calls():
    out = {}
    tree = ast.parse(open(SRC, encoding="utf-8").read(), filename=SRC)
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id == "finding"):
            continue
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        data = _lit(kw.get("data")) if "data" in kw else {}
        if not isinstance(data, dict):
            data = {}
        cid = data.get("catalogue_id")
        if not (isinstance(cid, str) and cid):
            continue
        rec = {
            "title": _lit(kw.get("title")),
            "risk": _lit(kw.get("severity")),
            "description": _lit(kw.get("description")),
            "remediation": data.get("remediation"),
        }
        out.setdefault(cid, rec)  # first occurrence wins
    return out


def build_entry(cid, d):
    return {
        "id": cid,
        "title": d.get("title") or cid,
        "aliases": [],
        "source_tools": ["forge"],
        "risk": (d.get("risk") or "MEDIUM"),
        "description": d.get("description") or (d.get("title") or ""),
        "impact": d.get("description") or (d.get("title") or ""),
        "cwe": [], "cve_examples": [], "cvss_v3_base": None, "cvss_vector": "",
        "nessus_plugin_ids": [], "qualys_qids": [], "owasp_web": "", "owasp_api": "",
        "nist_csf2": [], "nist_800_53": [], "nist_800_171": [], "pci_dss_4": [],
        "iso_27001": [], "iso_27002": [], "soc2": [], "hitrust": [], "gdpr": [],
        "mitre_attack": [], "searchsploit_terms": [], "metasploit_modules": [], "kev": False,
        "remediation_brief": d.get("remediation") or "",
        "remediation_component": "", "remediation_category": "", "remediation_effort": "",
        "validation_tools": ["forge"],
    }


def main():
    check = "--check" in sys.argv
    doc = json.load(open(CAT))
    cat = doc["entries"]
    have = {e["id"] for e in cat}
    calls = extract_calls()
    missing = sorted(set(calls) - have)
    if check:
        if missing:
            print("MISSING catalogue entries for emitted ids:", len(missing), missing[:15])
            sys.exit(1)
        print(f"OK — all {len(calls)} emitted catalogue_ids present in the catalogue")
        return
    if not missing:
        print("nothing to add; catalogue already covers every emitted id")
        return
    for cid in missing:
        cat.append(build_entry(cid, calls[cid]))
    cat.sort(key=lambda e: e["id"])
    bad = [e["id"] for e in cat if set(e) != set(SCHEMA_KEYS)]
    if bad:
        print("WARNING non-standard key set:", bad[:10])
    doc["entries"] = cat
    json.dump(doc, open(CAT, "w"), indent=2)
    open(CAT, "a").write("\n")
    print(f"added {len(missing)} entries; catalogue now {len(cat)} entries")
    print("sample:", missing[:5])


if __name__ == "__main__":
    main()
