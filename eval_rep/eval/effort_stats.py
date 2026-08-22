#!/usr/bin/env python3
"""
Compute the effort substrate (tokens, tool calls, subagents, wall-clock) for one
/vulnhunt run from its Claude Code JSONL transcript (main session + subagents).

    python3 eval/effort_stats.py <transcript-uuid> [projects_dir]

Prints an `effort` JSON block ready to paste into a run's manifest entry or the
add_run_workflow args. Default projects_dir is this repo's session store.
Cost in $ is operator-reported and is NOT derived here.
"""
import json, os, glob, sys
from datetime import datetime

DEFAULT_PROJ = os.path.expanduser("~/.claude/projects/-Users-schenksj-tmp-x-vulnhunter")

def files_for(base, sid):
    out = [os.path.join(base, sid + ".jsonl")]
    out += glob.glob(os.path.join(base, sid, "subagents", "agent-*.jsonl"))
    return [f for f in out if os.path.exists(f)]

def parse(base, sid):
    fin = fout = cread = cwrite = tools = asst = subs = 0
    ts = []
    for f in files_for(base, sid):
        if "subagents" in f: subs += 1
        for line in open(f, errors="ignore"):
            line = line.strip()
            if not line: continue
            try: o = json.loads(line)
            except: continue
            if o.get("timestamp"): ts.append(o["timestamp"])
            msg = o.get("message") if isinstance(o.get("message"), dict) else None
            if not msg: continue
            u = msg.get("usage") or {}
            fin += u.get("input_tokens", 0) or 0
            fout += u.get("output_tokens", 0) or 0
            cread += u.get("cache_read_input_tokens", 0) or 0
            cwrite += u.get("cache_creation_input_tokens", 0) or 0
            c = msg.get("content")
            if isinstance(c, list):
                tools += sum(1 for b in c if isinstance(b, dict) and b.get("type") == "tool_use")
            if msg.get("role") == "assistant": asst += 1
    dur = None
    if len(ts) >= 2:
        ts.sort()
        p = lambda t: datetime.fromisoformat(t.replace("Z", "+00:00"))
        dur = (p(ts[-1]) - p(ts[0])).total_seconds()
    return {"input_tokens": fin, "output_tokens": fout, "cache_read": cread, "cache_write": cwrite,
            "tool_calls": tools, "subagents": subs,
            "wallclock_min": round(dur/60) if dur else None}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python3 eval/effort_stats.py <transcript-uuid> [projects_dir]"); sys.exit(1)
    base = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_PROJ
    print(json.dumps(parse(base, sys.argv[1]), indent=2))
