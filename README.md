# rule-hit-explainer

A zero-dependency Python CLI that answers two questions about a
Clash-style routing rule list:

1. **Which rule actually hits this host?** Rules are evaluated top to
   bottom, first match wins — this shows the winning line and policy.
2. **Which rules can never hit?** `--audit` flags rules fully shadowed
   by an earlier, broader rule (a common source of "why is this site
   still going direct?" confusion).

## Usage

```bash
python3 rule_hit.py rules.txt www.google.com 10.1.2.3
# www.google.com -> PROXY  (line 3: DOMAIN-SUFFIX,google.com,PROXY)
# 10.1.2.3 -> DIRECT  (line 5: IP-CIDR,10.0.0.0/8,DIRECT)

python3 rule_hit.py --audit rules.txt
# line 6 (DOMAIN,mail.google.com,DIRECT) can never hit: already covered by line 3 ...
```

Rules can also be piped in: `cat rules.txt | python3 rule_hit.py - example.com`

## Supported rule types

`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`,
and `MATCH` / `FINAL` as the fallback. Blank lines and `#` comments
are ignored; unrecognized lines are reported as warnings, not errors.

## Requirements

Python 3.8+, standard library only.
