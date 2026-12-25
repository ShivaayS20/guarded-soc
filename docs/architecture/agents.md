# Agents

Four agents are planned. The first one, the Threat Investigator, exists. It is one file, `app/agents/investigator.py`, with its instructions, its task and the format of its answer. `app/orchestration/workflow.py` runs it for one incident and stores what it found and used.

## The loop

The loop is in `app/agents/loop.py` and does not depend on the agent:

1. The model gets its instructions, the task and its tools.
2. It calls tools. Every call goes through the gateway.
3. It ends by calling `submit_findings`.

Findings are accepted only if they fit the schema and **cite only events that a tool returned in this run**. Refused findings go back to the model with the reason, so it can correct them. After three mistakes the agent fails.

This proves that cited events exist and were seen. It does not prove that the sentence about them is right.

## Limits

| Setting in `.env` | Default | Meaning |
|---|---|---|
| `AGENT_MAX_TOOL_CALLS` | 15 | Tool calls of one agent in one run |
| `AGENT_MAX_TOKENS` | 300,000 | Input and output tokens. Every call sends the conversation again. |
| `AGENT_MAX_SECONDS` | 300 | Time, including waiting for the rate limit |

At a limit the model gets one last task: submit what it has. The result is then `partial` and names the limit. This last step may take up to a minute longer.

## Threat Investigator

**Question:** what happened?

**Tools:** `get_incident_context`, `search_events`, `get_event_details`, `get_related_events`.

**Findings:** summary, relevant events, timeline, affected entities and missing evidence. Everything stated as a fact needs at least one event ID. Missing evidence needs none, because it says what was not found.

**Hostile text:** attackers can write into logs. Events reach the model as tool results, and the instructions say that they are data. That is only advice to a model. The real protection is that the agent has no tool that changes or sends anything.

## The model

| | |
|---|---|
| Provider | Google Gemini, free tier, through its REST API |
| Model | `gemini-3.5-flash-lite`, set per agent in `app/llm/models.yaml` |
| Key | `GEMINI_API_KEY` in `.env`, sent in a header and never logged |

**Google uses content from the free tier to improve its products.** Only the public OTRF recordings and synthetic data may be sent. Never use this with real company logs.

Another provider needs one new class with the method `complete` (`app/llm/provider.py`). Agents do not change.

Calls are spaced out to 10 per minute. Short problems are tried again; a used-up daily quota stops the run at once.

## Cost

The cost of each call:

```
cost = (input − cached input) × input price
     + cached input × cached price
     + output, including thinking × output price
```

Prices are in `models.yaml`, per million tokens at list price. The free tier charges nothing, so the figures say what a paid run would cost. `investigation_runs` holds the totals. `agent_findings` holds the findings, tokens, cost and duration of each agent.
