# Development Log (Task 5)

AI assistant: Claude (Anthropic), model Claude Sonnet 5.5 (`claude-sonnet-5-5`), used in separate sessions without access to other projects.
Approaches compared later (PA5): **Code Generation** (AI writes code) and **Code Review** (AI analyses existing code).
Times: own wall-clock minutes, measured per phase (implementation, verification, correction).

| # | Date | Task | Acceptance criteria | AI tool / model | Approach | Context given to AI | T impl | T verif | T corr | Defects found | Decision & verification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-12 | Task 1: research problem, requirements, AC-01…AC-13, DT-1…DT-6, ET-1…ET-6 | ≥ 8 verifiable AC; 6 DT + 6 ET with expected results | Claude Opus 5.5 (discussion; drafts of AC proposed, confirmed and edited by the author) | — (planning, no code) | assignment PDF, thesis topic | — | — | — | — | Requirements fixed in commit 1. ET kept outside the repository; SHA-256 of `eval_tests.py` = `10da54d870ba9d4bb986b81d0e5edbd449a85d1dbcbd56fd3a5bb5d42617c0e3`. Instructor confirmed the direction on 2026-12-17 |
| 2 | 2026-12-19 | Task 2: project context (`docs/context.md`) and prompts for the prototype | AC-01…AC-13 | Claude Opus 5.5 (drafts), reviewed by the author | — (context preparation) | requirements.md | — | — | — | — | Context committed in `28df51b`; prompts kept with the AI logs |
| 3 | 2026-12-19 | C1 frame format + packer (`frame.py`, `tx.py`, `tests/proto/test_frame_tx.py`) | AC-10 | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 1 | 2 | 6 | 0 | 0 | First answer used unchanged (files transferred from the answer by Claude Opus 5.5 without edits); pytest: 29 passed, 6 xfailed (C6 not implemented). Response in `ai_logs/c1_response.md` |
| 4 | 2026-12-19 | C2 channel simulation (`channel_sim.py`, `tests/proto/test_channel_sim.py`) | — (external test environment; determinism for AC-09) | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 2 (same chat) | 2 | 2 | 0 | 0 | First answer used unchanged (files transferred by Claude Opus 5.5 without edits). Model added `flush()` to release frames held for reordering at end of stream; accepted. pytest: 44 passed, 6 xfailed. Response in `ai_logs/c2_response.md` |
