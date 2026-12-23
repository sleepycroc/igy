# Codex state store coverage

For saved values, masking covers the exact stored spelling. `igy add` and
`igy import` refuse alternate spellings of the same entry (#54 tracks broader support).

Source: the SQLite schema from a fresh Codex exec session (0.163.0, fake loopback provider). The capture and positive/negative disk scans are in issue 21's evidence directory under state/. The .schema dump, not a filename version, describes the layout.

The fake user turn was present verbatim in threads.title, threads.first_user_message and threads.preview, and in the state WAL. The same run put the fake command/result in thread_history, not in a state tool-result column. The remaining fields below are classified from their definitions; the probe did not populate every table.

| Table | User or tool content eligible for masking |
|---|---|
| threads | title, first_user_message, preview, name, agent_nickname, agent_role |
| thread_dynamic_tools | description and input_schema (JSON); name/namespace identify callable tools |
| thread_attachments | payload (structured content); identity_key is part of a unique constraint |
| projects | name and metadata (JSON) |
| thread_sections | name and appearance |
| external_agent_config_imports | successes, failures |
| rollout_migration_skipped_rollouts | skip_reason |
| guardian_review_feedback | record is a BLOB. Report populated values, never decode or overwrite them. |

Other observed columns are operational (IDs, paths, timestamps, foreign keys, policy, model/provider names, migration cursors, remote-control enrollment, etc.). They must not be rewritten as if they were messages. Scan text for sensitive content and report instead of altering operational fields. Do not inspect SQLite internals or SQLx's own migration ledger/checksums, which are not conversation payloads. The scrubber discovers columns at runtime, uses SQLite storage types rather than guessing that a BLOB is UTF-8, and leaves unknown sensitive fields intact and reported. A session selector excludes other thread IDs and global tables without a thread owner; all-session runs include those global tables.
Only `thread_dynamic_tools.input_schema`, `thread_attachments.payload` and `projects.metadata` use structured JSON masking. Malformed JSON in those columns falls back to text masking. All other text, including JSON-shaped user prompts, is masked as a single decoded string; JSONL member names remain structural, but string values are always text.
