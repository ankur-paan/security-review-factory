---
name: finding-deck-html-design
description: Design three clear, animated HTML presentation pages for one evidence-backed software finding.
---

# HTML design skill

Produce structured page content for the factory renderer. Do not emit raw HTML, CSS, JavaScript, Markdown fences, or external assets.

## Page plan

1. Classification: a short title, a precise summary, provisional CWE and severity. The renderer adds CVE metadata only from an operator-supplied mapping. State unknowns explicitly.
2. Exploration: two to eight ordered steps that show how a declared entry might reach the finding. Label each step `source`, `inference`, or `proposed`. A source step needs an exact evidence ref. Do not present inference as observed execution.
3. Patches: one to six concrete proposed changes. Give a reason and a validation action for each. Never say the patch was applied or the test passed.

## Visual direction

Use a light, minimalist design. Use warm white, charcoal text, fine rules, and one restrained accent color. Use clear visual hierarchy and useful whitespace. Keep animation subtle. The local renderer supplies keyboard navigation, a staged chain reveal, responsive layouts, and reduced-motion support. Do not add invented metrics.

Use ASD-STE100 Simplified Technical English, Issue 9, for the slide text. Use short sentences, one topic in each sentence, and active voice where possible. Use a maximum of 25 words in descriptive sentences and 20 words in instructions. Use approved words and technical names consistently. The reviewer must check the wording. The app checks sentence length and semicolons, but this check does not prove full standard compliance.

## Evidence

Every factual claim must be supported by the supplied source refs or qualified as an inference. Preserve uncertainty. The independent reviewer must reject both overclaims and underclaims. It must reject unsupported CVE, severity, reachability, exploitation, and patch-result claims.
