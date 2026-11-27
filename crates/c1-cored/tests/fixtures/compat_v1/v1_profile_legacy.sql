-- Frozen v1 legacy profile.sqlite fixture (predates preferences.writer_host_id and preferences.deleted).
CREATE TABLE projects (
    project_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    owner_socket TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE hosts (
    host_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('core', 'executor')),
    endpoint TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    writer_host_id TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE preferences (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO projects VALUES (
    'proj-legacy',
    'Legacy Project',
    '/workspace/legacy',
    'mac-core-v1',
    '/tmp/mac-core-v1.sock',
    3,
    1700000000000,
    1700000050000
);
INSERT INTO hosts VALUES (
    'host-briq',
    'Briq Linux',
    'executor',
    'ssh://briq/tmp/execd.sock',
    1700000040000,
    'mac-core-v1',
    0
);
INSERT INTO preferences VALUES (
    'default_model',
    '{"provider":"anthropic","modelId":"claude-sonnet-4-5"}',
    1700000030000
);
INSERT INTO preferences VALUES (
    'op_pref:concise',
    '{"label":"Concise replies","value":"Keep answers under 5 bullets","category":"communication"}',
    1700000035000
);
INSERT INTO preferences VALUES (
    'sys:explain_count',
    '{"count":4}',
    1700000036000
);
