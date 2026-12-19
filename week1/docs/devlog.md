# Development Log (Task 5)

AI assistant: Claude (Anthropic), model Claude Sonnet 5.5 (`claude-sonnet-5-5`), used in separate sessions without access to other projects.
Approaches compared later (PA5): **Code Generation** (AI writes code) and **Code Review** (AI analyses existing code).
Times: own wall-clock minutes, measured per phase (implementation, verification, correction).

| # | Date | Task | Acceptance criteria | AI tool / model | Approach | Context given to AI | T impl | T verif | T corr | Defects found | Decision & verification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-12 | Task 1: research problem, requirements, AC-01…AC-13, DT-1…DT-6, ET-1…ET-6 | ≥ 8 verifiable AC; 6 DT + 6 ET with expected results | Claude Opus 5.5 (discussion; drafts of AC proposed, confirmed and edited by the author) | — (planning, no code) | assignment PDF, thesis topic | — | — | — | — | Requirements fixed in commit 1. ET kept outside the repository; SHA-256 of `eval_tests.py` = `10da54d870ba9d4bb986b81d0e5edbd449a85d1dbcbd56fd3a5bb5d42617c0e3`. Instructor confirmed the direction on 2026-12-17 |
