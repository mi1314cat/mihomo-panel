#!/usr/bin/env python3
"""WARP egress marking (test version). Calls warp-core CLI gen; no WARP logic here.
Node egress: direct | warp | landing:<tag>. Priority landing > warp > direct.
Usage: warp_egress.py --inbound-tag TAG --egress warp [--warp-core BIN] < config.json
Mihomo: stdin/stdout YAML text. Others: JSON.
"""
import argparse, json, subprocess, sys
KERNEL = "mihomo"
PRIORITY = {"landing": 0, "warp": 1, "direct": 2}
def parse_egress(v):
    if v.startswith("landing:"): return "landing", v.split(":",1)[1]
    if v in ("warp","direct"): return v, "landing"
    raise ValueError(f"bad egress: {v}")
def wc_fragment(kind, inbound_tag, egress, landing_tag, warp_core, fail_mode="open"):
    cmd=[warp_core,"gen",kind,"--kernel",KERNEL,"--json","--fail-mode",fail_mode]
    if kind=="route": cmd+=["--inbound-tag",inbound_tag,"--egress",egress,"--landing-tag",landing_tag]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
    if r.returncode!=0: raise RuntimeError(f"warp-core gen {kind} failed: {r.stdout} {r.stderr}")
    return json.loads(r.stdout)["data"]["fragment"]
def apply_mark(config, inbound_tag, egress_value, warp_core="warp-core", fail_mode="open", provider=None):
    egress, landing_tag = parse_egress(egress_value)
    get = provider or (lambda kind: wc_fragment(kind,inbound_tag,egress,landing_tag,warp_core,fail_mode))
    if KERNEL=="mihomo":
        text=config
        if egress=="warp" and "name: warp" not in text:
            frag=get("outbound"); proxies=frag.split("proxies:\n",1)[1]
            text=text.replace("rules:", "proxies:\n"+proxies+"rules:",1) if "proxies:" not in text else text
        rule=get("route")
        # proxy-groups (fallback 健康优先组) 一并合并, 只抄规则行不够
        if "proxy-groups:" in rule and "proxy-groups:" not in text:
            grp=rule.split("rules:")[0]
            text=text.replace("rules:", grp+"rules:",1)
        lines=[l for l in rule.splitlines() if l.strip().startswith("- ")]
        add=[l for l in lines if l.strip() not in text]
        if add:
            block="\n".join(add)+"\n"
            # 规则前置到 MATCH 之前 (追加末尾永远匹配不到)
            text=text.replace("  - MATCH,", block+"  - MATCH,",1) if "  - MATCH," in text else text.rstrip()+"\n"+block
        return text
    cfg=json.loads(json.dumps(config))
    if egress=="warp":
        frag=get("outbound")
        if KERNEL=="sing-box":
            eps=cfg.setdefault("endpoints",[])
            for e in frag.get("endpoints",[]):
                if e["tag"] not in [x.get("tag") for x in eps]: eps.append(e)
        elif KERNEL=="xray":
            obs=cfg.setdefault("outbounds",[])
            if frag["tag"] not in [x.get("tag") for x in obs]: obs.append(frag)
        elif KERNEL=="hy2":
            cfg["outbounds"]=frag["outbounds"]+[o for o in cfg.get("outbounds",[]) if o.get("name")!="warp"]
    route=get("route")
    if KERNEL=="sing-box":
        rules=cfg.setdefault("route",{}).setdefault("rules",[])
        for r in route["route"]["rules"]:
            if r not in rules: rules.append(r)
    elif KERNEL=="xray":
        rules=cfg.setdefault("routing",{}).setdefault("rules",[])
        for r in route["routing"]["rules"]:
            if r not in rules: rules.append(r)
    elif KERNEL=="hy2":
        cfg["acl"]=route["acl"]
    return cfg
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--inbound-tag",required=True)
    ap.add_argument("--egress",required=True); ap.add_argument("--warp-core",default="warp-core")
    ap.add_argument("--fail-mode",default="open",choices=["open","closed"]); a=ap.parse_args()
    raw=sys.stdin.read()
    cfg=raw if KERNEL=="mihomo" else json.loads(raw)
    out=apply_mark(cfg,a.inbound_tag,a.egress,a.warp_core,a.fail_mode)
    print(out if isinstance(out,str) else json.dumps(out,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
