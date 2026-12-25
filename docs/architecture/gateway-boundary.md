# Gateway boundary

Agents never read protected data directly. They ask the gateway, and code decides, never the model.

This is the first version of the gateway. Agents know only the handles, so it can change without changing them.

```
agent → ToolHandle → Gateway.call
                       1. is the tool registered, are the arguments valid?
                       2. policy service: ALLOW, DENY or REQUIRE_APPROVAL
                       3. write gateway_requests and audit_logs
                       4. only after ALLOW: issue a GatewayContext and run the tool
```

## The parts

| Part | Task |
|---|---|
| `mcp_gateway/handles.py` | `ToolHandle`: all an agent gets. Agent identity and run are fixed inside it and are not arguments. |
| `mcp_gateway/gateway.py` | Checks arguments, asks the policy service, records, runs the tool |
| `mcp_gateway/context.py` | `GatewayContext`: proof that one call was allowed. Works once, and only for its tool. |
| `policies/service.py` | The only place that decides what a caller may do |
| `policies/policies.yaml` | Agents, tools, permissions and policies. `scripts/seed_gateway.py` loads it. |
| `tools/protected/events.py` | The four tools that read events |

## How a decision is made

1. The agent and the tool must be registered and switched on.
2. The agent needs a permission for the tool. Without one the answer is DENY.
3. Numeric arguments must stay below the limits of the permission.
4. Policies can only restrict further. DENY wins over REQUIRE_APPROVAL.

Every decision names its rules and the `policy_version`. Every change of the policies raises that version by one. Policies are switched off, never deleted.

## Fail closed

Any error means DENY. The database stops a policy query after 2 seconds. That raises an exception, `Gateway.decide` turns every exception into DENY with the rule `policy-error`, and the tool is never reached. Invalid arguments and a request that cannot be recorded also give DENY.

## What a run can see

A run sees only recordings that its incident has events from. Events of other recordings look as if they did not exist.

## What this does not guarantee

Python cannot make a module impossible to import. The protection is:

1. **By structure:** agents get only handles, and a direct call of a protected tool fails without a valid context.
2. **By a check:** `tests/security/test_agent_imports.py` reads the imports of every agent module and fails if one is not allowed.
3. **Not guaranteed:** code that is written on purpose to get around this, inside the same process, could do it. The model cannot, because it can only call the handles it was given.

## Not there yet

- API keys for external agents.
- Inspection for sensitive data, and removing it from stored arguments. Until then `gateway_requests` stores arguments as they are.
