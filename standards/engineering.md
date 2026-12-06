# Engineering standards

- Organize modules around responsibilities and domain boundaries. Keep dependency direction explicit.
- Maintain one authority per responsibility. Remove obsolete implementations rather than accumulating compatibility layers.
- Derive configuration from source data wherever practical; avoid hard-coded project inventories and duplicated policy.
- Choose algorithms based on time and space complexity, then measure actual bottlenecks.
- Use bounded concurrency and event-driven execution when appropriate. Reuse resources and avoid unnecessary I/O.
- Prefer explicit, stable public interfaces and precise types. Keep names consistent with domain terminology.
- Write concise English comments explaining non-obvious design decisions.
- Use locked dependencies and reproducible project-owned commands. Prefer uv for Python and pnpm for JavaScript when suitable.
- Use Git for history. Keep changes coherent, and verify actual behavior before publishing.

Project architecture and public contracts remain under project ownership. See [working practices](working-practices.md) for context-sensitive development, review and release guidance.
