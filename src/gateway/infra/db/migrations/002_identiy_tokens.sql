CREATE TABLE agent_tokens (
  token_hash TEXT PRIMARY KEY,
  agent_id   TEXT NOT NULL REFERENCES agents(agent_id),
  task_id    TEXT NOT NULL REFERENCES tasks(task_id),
  issued_at  TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE INDEX agent_tokens_by_task ON agent_tokens(task_id);

CREATE TABLE operator_nonces (
  nonce        TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  used_at      TEXT NOT NULL
);