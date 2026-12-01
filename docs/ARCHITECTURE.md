# Laboratory architecture

Five containerised components, orchestrated from a single compose file so the environment stands up
reproducibly, plus a runner container that plays the agent and then the attacker. The design is
vendor-neutral so that the result is a property of the mechanism rather than of any one cloud
provider.

```
  human principal
        |
        v
   [ idp ]  identity provider: issues the starting grant, signs every token, publishes its JWKS
        |
        v
  [ agent ]  over-scoped AI-agent workload, played by the runner process (no MCP in this lab);
        |    the same runner then plays the attacker who replays the stolen token
        v
  [ broker ]  RFC 8693 token-exchange endpoint (POST /token)   <-- the component under test
        |          passthrough | enforcing
        v
 [ resource-a ]  mock SaaS data API (bulk-query and record-read endpoints), the audience the
        |        delegation is for, standing in for the Salesforce object store of UNC6395
 [ resource-b ]  second API, the target of the attacker's pivot
        |
        v
 [ logsink ]  captures every issuance, exchange, refusal and presentation
```

## The bounded token shape

| Property | Value enforced | Primitive property closed |
|----------|----------------|---------------------------|
| `aud` | exactly one resource server | revocation boundary |
| `scope` | least privilege for the task, never the inherited scope | delegated scope |
| `exp` | minutes, no refresh | trust-compounding step |
| `act` / `may_act` | delegation recorded and pre-authorised | principal |

## Why the chain breaks where it does

The theft and the replay still succeed: the stolen token is valid for its own audience, so
`T1528` and `T1550.001` complete in both runs. The chain breaks at the delegation step,
`T1078.004`, where the attacker tries to operate as a broadly privileged cloud account with three
requests, and a different property refuses each:

- the bulk query against resource-a is refused by **least scope** (`records:bulkQuery` is not granted);
- the pivot to resource-b is refused by the **single pinned audience**;
- the attempt to trade the token up at the broker is refused by **`may_act`**, and the broker's
  audience policy would refuse it as well.

The ablation (`python attack/ablation.py`, results in `results/ablation.json`) shows which property
carries the result. Across all sixteen combinations the chain completes exactly when least scope is
disabled. Disabling audience pinning alone moves the break downstream to `T1552`, because the pivot
then succeeds but the bulk query that feeds the harvest is still refused. The short lifetime is not
exercised, since the attacker replays the token at once, and `may_act` is redundant on this chain.

This is a property of the token shape rather than of this implementation: a least-scoped,
audience-pinned token cannot serve as the broad, reusable credential the attack needs, which is why
the result follows from how RFC 8693 is specified rather than from a fortunate configuration.
