# Agreement between all labels of the gold CVEs

Made by `python compare.py` (on branch `claude-blind-labels`; Claude Sonnet's blind labels are left out here). Each pair is compared on the CVEs both labelled. Kappa: 1 = perfect, 0 = no better than chance; 0.6 or more counts as substantial.

The gold labels were proposed by Claude Opus 5.5 and reviewed by the team, so agreement between gold and another Claude model is not independent evidence: the two may share the same blind spots. The reality labels were checked by Claude Opus 5.5 too.

| field | labels A | labels B | CVEs | identical | kappa |
|---|---|---|---|---|---|
| bug_type | gold | gold (reality) | 200 | 98% | 0.98 |
| bug_type | gold | nicusor (blind person) | 33 | 94% | 0.93 |
| bug_type | gold | deepseek-flash (LLM) | 200 | 89% | 0.87 |
| bug_type | gold | deepseek-flash research (LLM) | 52 | 85% | 0.81 |
| bug_type | gold (reality) | nicusor (blind person) | 33 | 97% | 0.96 |
| bug_type | gold (reality) | deepseek-flash (LLM) | 200 | 89% | 0.87 |
| bug_type | gold (reality) | deepseek-flash research (LLM) | 52 | 85% | 0.81 |
| bug_type | nicusor (blind person) | deepseek-flash (LLM) | 33 | 85% | 0.83 |
| bug_type | nicusor (blind person) | deepseek-flash research (LLM) | 3 | 100% | 1.00 |
| bug_type | deepseek-flash (LLM) | deepseek-flash research (LLM) | 52 | 87% | 0.84 |
| attacker | gold | gold (reality) | 200 | 74% | 0.65 |
| attacker | gold | nicusor (blind person) | 33 | 61% | 0.44 |
| attacker | gold | deepseek-flash (LLM) | 200 | 74% | 0.61 |
| attacker | gold | deepseek-flash research (LLM) | 52 | 42% | 0.00 |
| attacker | gold (reality) | nicusor (blind person) | 33 | 64% | 0.48 |
| attacker | gold (reality) | deepseek-flash (LLM) | 200 | 60% | 0.46 |
| attacker | gold (reality) | deepseek-flash research (LLM) | 52 | 62% | 0.42 |
| attacker | nicusor (blind person) | deepseek-flash (LLM) | 33 | 58% | 0.40 |
| attacker | nicusor (blind person) | deepseek-flash research (LLM) | 3 | 0% | 0.00 |
| attacker | deepseek-flash (LLM) | deepseek-flash research (LLM) | 52 | 42% | 0.00 |
| impact | gold | gold (reality) | 200 | 90% | 0.87 |
| impact | gold | nicusor (blind person) | 33 | 85% | 0.78 |
| impact | gold | deepseek-flash (LLM) | 200 | 82% | 0.74 |
| impact | gold | deepseek-flash research (LLM) | 52 | 73% | 0.63 |
| impact | gold (reality) | nicusor (blind person) | 33 | 88% | 0.82 |
| impact | gold (reality) | deepseek-flash (LLM) | 200 | 82% | 0.73 |
| impact | gold (reality) | deepseek-flash research (LLM) | 52 | 77% | 0.67 |
| impact | nicusor (blind person) | deepseek-flash (LLM) | 33 | 82% | 0.73 |
| impact | nicusor (blind person) | deepseek-flash research (LLM) | 3 | 67% | 0.00 |
| impact | deepseek-flash (LLM) | deepseek-flash research (LLM) | 52 | 71% | 0.57 |
