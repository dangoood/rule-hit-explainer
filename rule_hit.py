#!/usr/bin/env python3
"""Explain which proxy routing rule hits a host, and spot shadowed rules.

Zero dependencies. Rules use a Clash-style line format:

    DOMAIN,example.com,DIRECT
    DOMAIN-SUFFIX,google.com,PROXY
    DOMAIN-KEYWORD,youtube,PROXY
    IP-CIDR,10.0.0.0/8,DIRECT
    MATCH,PROXY

Usage:
    python3 rule_hit.py rules.txt www.google.com
    python3 rule_hit.py rules.txt 10.1.2.3
    python3 rule_hit.py --audit rules.txt
"""
import argparse
import ipaddress
import sys
from dataclasses import dataclass


@dataclass
class Rule:
    line: int
    kind: str
    value: str
    policy: str
    raw: str


def parse(text):
    rules, errors = [], []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        kind = parts[0].upper()
        if kind in ("MATCH", "FINAL"):
            if len(parts) < 2:
                errors.append((no, raw))
                continue
            rules.append(Rule(no, "MATCH", "", parts[1], raw))
        elif kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"):
            if len(parts) < 3:
                errors.append((no, raw))
                continue
            value = parts[1].lower().rstrip(".") if kind.startswith("DOMAIN") else parts[1]
            rules.append(Rule(no, kind, value, parts[2], raw))
        else:
            errors.append((no, raw))
    return rules, errors


def matches(rule, host):
    host = host.strip().lower().rstrip(".")
    if rule.kind == "MATCH":
        return True
    if rule.kind == "DOMAIN":
        return host == rule.value
    if rule.kind == "DOMAIN-SUFFIX":
        return host == rule.value or host.endswith("." + rule.value)
    if rule.kind == "DOMAIN-KEYWORD":
        return rule.value in host
    if rule.kind in ("IP-CIDR", "IP-CIDR6"):
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(rule.value, strict=False)
        except ValueError:
            return False
    return False


def explain(rules, host):
    for rule in rules:
        if matches(rule, host):
            return rule
    return None


def subsumes(a, b):
    """True if every host matching b also matches earlier rule a."""
    if a.kind == "MATCH":
        return True
    if a.kind == "DOMAIN-SUFFIX" and b.kind in ("DOMAIN", "DOMAIN-SUFFIX"):
        return b.value == a.value or b.value.endswith("." + a.value)
    if a.kind == "DOMAIN-KEYWORD" and b.kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
        return a.value in b.value
    if a.kind == b.kind and a.value == b.value:
        return True
    if a.kind in ("IP-CIDR", "IP-CIDR6") and b.kind in ("IP-CIDR", "IP-CIDR6"):
        try:
            return ipaddress.ip_network(b.value, strict=False).subnet_of(
                ipaddress.ip_network(a.value, strict=False))
        except (ValueError, TypeError):
            return False
    return False


def audit(rules):
    shadowed = []
    for i, rule in enumerate(rules):
        for earlier in rules[:i]:
            if subsumes(earlier, rule):
                shadowed.append((rule, earlier))
                break
    return shadowed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("rules", help="rules file, or - for stdin")
    ap.add_argument("hosts", nargs="*", help="hostnames or IPs to test")
    ap.add_argument("--audit", action="store_true", help="report rules shadowed by earlier ones")
    args = ap.parse_args(argv)

    text = sys.stdin.read() if args.rules == "-" else open(args.rules, encoding="utf-8").read()
    rules, errors = parse(text)
    for no, raw in errors:
        print(f"warning: line {no} not understood: {raw}", file=sys.stderr)

    if args.audit:
        found = audit(rules)
        if not found:
            print(f"ok: {len(rules)} rules, none shadowed")
        for rule, earlier in found:
            print(f"line {rule.line} ({rule.raw.strip()}) can never hit: "
                  f"already covered by line {earlier.line} ({earlier.raw.strip()})")
        return 0

    if not args.hosts:
        ap.error("give at least one host, or use --audit")
    for host in args.hosts:
        hit = explain(rules, host)
        if hit:
            print(f"{host} -> {hit.policy}  (line {hit.line}: {hit.raw.strip()})")
        else:
            print(f"{host} -> no rule matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
