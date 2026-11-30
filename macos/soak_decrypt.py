#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import resource
import time
from pathlib import Path

from native_decrypt import NativeDecryptor, load_pairs


def proc_stats(pid):
    try:
        out = subprocess.check_output(["ps", "-o", "rss=,%cpu=,time=", "-p", str(pid)], text=True).strip().split()
        rss = int(out[0]) if len(out) > 0 else 0
        cpu_percent = float(out[1]) if len(out) > 1 else 0.0
        cpu_seconds = 0.0
        if len(out) > 2:
            parts = out[2].split(":")
            if len(parts) == 3:
                cpu_seconds = int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
            elif len(parts) == 2:
                cpu_seconds = int(parts[0]) * 60 + float(parts[1])
        return {"rssKb": rss, "cpuPercentLifetime": cpu_percent, "cpuSeconds": cpu_seconds}
    except Exception:
        return {"rssKb": 0, "cpuPercentLifetime": 0.0, "cpuSeconds": 0.0}


def rss_kb(pid):
    return proc_stats(pid)["rssKb"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--session", required=True)
    p.add_argument("--spec", action="append", required=True, help="adam|uri|pairs-dir|label")
    p.add_argument("--duration", type=float, default=120)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--pause", type=float, default=1.0)
    p.add_argument("--out", required=True)
    args = p.parse_args()
    specs = []
    for raw in args.spec:
        adam, uri, pairs, label = raw.split("|", 3)
        meta, rows = load_pairs(pairs, 0)
        specs.append({"adam": adam, "uri": uri, "pairs": pairs, "label": label, "meta": meta, "rows": rows})
    started = time.monotonic()
    dec = NativeDecryptor(args.session, timeout=45)
    ready_at = time.monotonic()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "startupSeconds": ready_at - started,
        "initialRssKb": rss_kb(dec.proc.pid),
        "iterations": 0,
        "samples": 0,
        "mismatches": 0,
        "errors": [],
        "peakRssKb": 0,
        "finished": False,
    }
    cursor = [0 for _ in specs]
    end = time.monotonic() + args.duration
    try:
        while time.monotonic() < end:
            for si, spec in enumerate(specs):
                if time.monotonic() >= end:
                    break
                try:
                    dec.open_key(spec["adam"], spec["uri"])
                    for _ in range(args.batch):
                        row = spec["rows"][cursor[si] % len(spec["rows"])]
                        cursor[si] += 1 + (len(spec["rows"]) // 5)
                        sample, ct, want = row
                        got = dec.decrypt_sample(ct)
                        rec["samples"] += 1
                        if got != want:
                            rec["mismatches"] += 1
                            rec["errors"].append({"kind": "mismatch", "label": spec["label"], "sample": sample["index"]})
                            raise RuntimeError("plaintext mismatch")
                    dec.close_key()
                    rec["iterations"] += 1
                    stats = proc_stats(dec.proc.pid)
                    rss = stats["rssKb"]
                    rec["peakRssKb"] = max(rec["peakRssKb"], rss)
                    with out.open("a") as f:
                        f.write(json.dumps({"t": round(time.monotonic() - started, 3), "event": "batch", "label": spec["label"], "iterations": rec["iterations"], "samples": rec["samples"], "rssKb": rss, "cpuSeconds": stats["cpuSeconds"], "cpuPercentLifetime": stats["cpuPercentLifetime"]}) + "\n")
                    time.sleep(args.pause)
                except Exception as e:
                    rec["errors"].append({"kind": type(e).__name__, "label": spec["label"], "message": str(e)[:200]})
                    raise
        rec["finished"] = True
    finally:
        rc, stderr = dec.finish_output()
        rec["processRc"] = rc
        rec["stderrBytes"] = len(stderr)
        final_stats = proc_stats(dec.proc.pid) if rc is None else {"rssKb": 0, "cpuSeconds": 0.0, "cpuPercentLifetime": 0.0}
        rec["finalRssKb"] = final_stats["rssKb"]
        rec["finalCpuSeconds"] = final_stats["cpuSeconds"]
        rec["wallSeconds"] = time.monotonic() - started
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        rec["childCpuSeconds"] = usage.ru_utime + usage.ru_stime
        rec["childCpuPercentOfWall"] = round(100 * rec["childCpuSeconds"] / max(rec["wallSeconds"], 0.001), 2)
        crash = Path(args.session) / "native-crash.json"
        if crash.exists() and crash.stat().st_size:
            try:
                c = json.loads(crash.read_text())
                rec["crash"] = {"signal": c.get("signal"), "stage": c.get("stage"), "frames": c.get("frames", [])[:8], "translatedSyscalls": c.get("translatedSyscalls")}
            except Exception:
                rec["crash"] = {"unparsed": True}
        summary = out.with_suffix(".summary.json")
        summary.write_text(json.dumps(rec, indent=2))
        print(json.dumps(rec, indent=2))
    return 0 if rec["finished"] and not rec["mismatches"] and not rec["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
