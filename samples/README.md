# samples/

Generated, not committed. Build the synthetic campaign with:

```bash
python tools/gen_samples.py --out samples
```

You get `web_sample.jsonl` (~43k events), `cloudtrail_sample.json`, and a fake
`harness_workspace/`. All IPs are RFC 5737 documentation ranges and all domains
are `.example`, so nothing here points at real infrastructure.
