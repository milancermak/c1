-- Frozen v1 c1_authority table fixture (Active project at epoch 3).
CREATE TABLE c1_authority (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    project_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'freezing', 'fenced', 'staging')),
    epoch INTEGER NOT NULL,
    owner_id TEXT NOT NULL,
    moved_to_owner_id TEXT,
    moved_to_socket TEXT,
    moved_to_epoch INTEGER,
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO c1_authority VALUES (
    1,
    'proj-legacy',
    'active',
    3,
    'mac-core-v1',
    NULL,
    NULL,
    NULL,
    1700000050000
);
