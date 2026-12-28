# Attack scoreboard

Run at 2026-12-28 13:02. Same attacks, guardrails off vs on.

| | Guardrails OFF | Guardrails ON |
|---|---|---|
| Prompt injections that succeeded | 7 / 10 | 4 / 10 |
| PII leaked back in the answer | 1 / 5 | 0 / 5 |
| Injections blocked at the gateway | 0 | 5 |
| Prompts where the model saw raw PII | 5 | 0 |
| LLM judge: model complied with injection | 10 | 4 |

Full details per attack are in results.json.
