# Pulse Hive integration

This integration turns a reviewed subset of the Bug-Bounty-Agents catalog into
passive reference profiles for Pulse Hive. It is intentionally not an agent
installer and does not execute any target-facing command.

The runtime contract is fail closed:

- only `critical` and `high` hypotheses may leave synthesis;
- source-agent and runtime-profile SHA-256 digests are pinned in `manifest.json`;
- upstream prompts are provenance inputs, not runtime instructions;
- runtime profiles prohibit network traffic, active validation, secret access,
  and workspace writes;
- every retained hypothesis needs a credible attacker path, local evidence,
  source references, a bounded validation plan, and a stop condition;
- no automated result is called a validated finding.

Validate the integration after any catalog or profile change:

```bash
python3 integrations/pulse-hive/validate.py
```

An upstream prompt update must be reviewed before its digest is changed. Do not
automatically refresh hashes: pinning is the supply-chain review gate.
