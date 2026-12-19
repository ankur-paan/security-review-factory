# Roles

The role contracts and wire schema live in [`reviewer/protocol.py`](../reviewer/protocol.py). The state transitions live in [`reviewer/engine.py`](../reviewer/engine.py). This page is the operator view.

1. **Scope reader** freezes a Git commit, lists every blob, and records exclusions and gaps. It never follows source instructions.
2. **Planner** divides eligible text into bounded units and marks likely interfaces. It adds operator-declared interface lines from a manifest.
3. **Reviewer A** maps ingress, trust boundaries and visible reachability for each assigned unit. It cites each marked line.
4. **Reviewer B** independently checks authorization, validation, secrets, outbound calls, persistence, bounds and test fidelity. It cites each marked line.
5. **Evidence gate** checks ticket identity, role, file, schema, prose bounds and exact source citations before persisting any vote.
6. **Arbiter** receives the two validated votes when either requests changes or expresses uncertainty. It resolves only what the source supports.
7. **Doctor** parks a unit after bounded invalid replies and records the reason. Other units continue.
8. **Integrator** records terminal unit decisions and produces counts, gaps, actions and evidence links. It never commits to the target repository.
9. **Presentation planner** reads all supported findings and assigns each exactly once to a theme.
10. **HTML designer** drafts three structured pages per finding using the local design skill.
11. **Presentation reviewer** checks all three pages for missing or exaggerated claims. A failure returns that finding to the designer; only passed pages enter the final deck.

All roles use the [JSON message standard](../docs/protocol.md). A model role has no command or network tool in this factory. The source it sees is a data field in a numbered ticket. The two model reviewers are separate calls; they may still share model bias, so a human should validate important findings.
