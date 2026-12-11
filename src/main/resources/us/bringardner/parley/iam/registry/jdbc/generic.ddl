-- parley-iam-registry-jdbc: generic DDL for the user registry (iam2 design, decisions 21 to 43).
--
-- File format (read by the registry's setup code, one file per database product):
--   * A block starts with a "-- block: <name>" line and ends at the next block line.
--   * A block holds one or more SQL statements, each ended by a semicolon at the end of a line.
--     No statement contains a semicolon inside a string.
--   * "-- create-if-missing: <query>": run the block only when the query fails (the table is not there).
--     The query is a SELECT ... WHERE 1 = 0 that returns no rows. Run it in autocommit mode, or roll back
--     after a failure, because PostgreSQL aborts a transaction on an error.
--   * "-- run-if-empty: <query>": run the block only when the query returns no rows (a seed row is missing).
--   * Blocks run in file order. A block with the same name in an override file replaces the generic one.
--   * MySQL, MariaDB and Oracle commit DDL at once, so every block can be run again after a failure.
--     The block iam_schema_version_1 is last, so a complete schema is the one that has it.
--
-- Rules for this file: no CREATE TABLE IF NOT EXISTS, no boolean columns, no auto-increment ids, no
-- reserved words, only lowercase names, and nothing a database vendor spells differently.
-- An id is a UUID made in Java and stored as text (VARCHAR(36)).
-- A nullable active_key holds the lowercase name while a record is not deleted and is NULL once it is,
-- so a plain UNIQUE constraint means "unique among records that are not deleted" (decision 41).
-- Databases that treat NULLs in a UNIQUE constraint as equal (SQL Server) need an override file.
-- A domain is an iam_entity row of kind 'domain', like a user or a group (decisions 120, 123). Every domain
-- row has the same domain_id, the nil UUID, so the one unique key on (domain_id, active_key) keeps domain
-- names unique among domains that are not deleted, as it keeps user and group names unique within a domain.
-- A user or group has the id of its domain row as domain_id. domain_kind is empty on a domain row and
-- 'domain' on a user or group; the composite foreign key on (domain_id, domain_kind) is skipped by every
-- database when domain_kind is empty, and forces a user or group to point at a real domain row.

-- block: iam_status
-- create-if-missing: SELECT id, name, description FROM iam_status WHERE 1 = 0
CREATE TABLE iam_status (
	id INTEGER NOT NULL,
	name VARCHAR(64) NOT NULL,
	description VARCHAR(255) NOT NULL,
	CONSTRAINT iam_status_pk PRIMARY KEY (id),
	CONSTRAINT iam_status_name_uq UNIQUE (name)
);

-- block: iam_entity
-- create-if-missing: SELECT id, domain_id, domain_kind, kind, name, name_key, active_key, status_id FROM iam_entity WHERE 1 = 0
-- A user's primary group is a row of iam_attribute named primary_group, not a column here (decision 48).
CREATE TABLE iam_entity (
	id VARCHAR(36) NOT NULL,
	domain_id VARCHAR(36) NOT NULL,
	domain_kind VARCHAR(8) DEFAULT NULL,
	kind VARCHAR(8) NOT NULL,
	name VARCHAR(255) NOT NULL,
	name_key VARCHAR(255) NOT NULL,
	active_key VARCHAR(255) DEFAULT NULL,
	status_id INTEGER NOT NULL,
	CONSTRAINT iam_entity_pk PRIMARY KEY (id),
	CONSTRAINT iam_entity_id_kind_uq UNIQUE (id, kind),
	CONSTRAINT iam_entity_domain_id_kind_uq UNIQUE (domain_id, id, kind),
	CONSTRAINT iam_entity_active_uq UNIQUE (domain_id, active_key),
	CONSTRAINT iam_entity_domain_fk FOREIGN KEY (domain_id, domain_kind) REFERENCES iam_entity (id, kind),
	CONSTRAINT iam_entity_status_fk FOREIGN KEY (status_id) REFERENCES iam_status (id),
	CONSTRAINT iam_entity_kind_ck CHECK (kind IN ('user', 'group', 'domain')),
	CONSTRAINT iam_entity_domain_ck CHECK ((kind = 'domain' AND domain_id = '00000000-0000-0000-0000-000000000000' AND domain_kind IS NULL)
		OR (kind <> 'domain' AND domain_kind = 'domain'))
);
CREATE INDEX iam_entity_name_idx ON iam_entity (domain_id, name_key);
CREATE INDEX iam_entity_kind_idx ON iam_entity (domain_id, kind);

-- block: iam_domain_auth_mechanism
-- create-if-missing: SELECT domain_id, domain_kind, mechanism FROM iam_domain_auth_mechanism WHERE 1 = 0
-- The authentication mechanisms a domain allows (decision 47); domain_kind is a fixed value so only a domain row qualifies.
CREATE TABLE iam_domain_auth_mechanism (
	domain_id VARCHAR(36) NOT NULL,
	domain_kind VARCHAR(8) DEFAULT 'domain' NOT NULL,
	mechanism VARCHAR(64) NOT NULL,
	CONSTRAINT iam_domain_auth_mechanism_pk PRIMARY KEY (domain_id, mechanism),
	CONSTRAINT iam_domain_auth_mechanism_domain_fk FOREIGN KEY (domain_id, domain_kind) REFERENCES iam_entity (id, kind),
	CONSTRAINT iam_domain_auth_mechanism_kind_ck CHECK (domain_kind = 'domain')
);

-- block: iam_membership
-- create-if-missing: SELECT domain_id, user_id, user_kind, group_id, group_kind FROM iam_membership WHERE 1 = 0
-- user_kind and group_kind are fixed values that make the composite foreign keys refuse a group as the
-- user and a user as the group. Both sides stay in one domain because both keys carry domain_id.
CREATE TABLE iam_membership (
	domain_id VARCHAR(36) NOT NULL,
	user_id VARCHAR(36) NOT NULL,
	user_kind VARCHAR(8) DEFAULT 'user' NOT NULL,
	group_id VARCHAR(36) NOT NULL,
	group_kind VARCHAR(8) DEFAULT 'group' NOT NULL,
	CONSTRAINT iam_membership_pk PRIMARY KEY (domain_id, user_id, group_id),
	CONSTRAINT iam_membership_user_fk FOREIGN KEY (domain_id, user_id, user_kind) REFERENCES iam_entity (domain_id, id, kind),
	CONSTRAINT iam_membership_group_fk FOREIGN KEY (domain_id, group_id, group_kind) REFERENCES iam_entity (domain_id, id, kind),
	CONSTRAINT iam_membership_user_ck CHECK (user_kind = 'user'),
	CONSTRAINT iam_membership_group_ck CHECK (group_kind = 'group')
);
CREATE INDEX iam_membership_group_idx ON iam_membership (domain_id, group_id);

-- block: iam_attribute
-- name holds data as well (alias.<address>), so it is wide; the value is as wide as a credential value.
-- Only the name is indexed: with a value this wide a (name, value) key would pass MySQL's 3072-byte key limit.
-- create-if-missing: SELECT entity_id, name, attribute_value FROM iam_attribute WHERE 1 = 0
CREATE TABLE iam_attribute (
	entity_id VARCHAR(36) NOT NULL,
	name VARCHAR(320) NOT NULL,
	attribute_value VARCHAR(4000) NOT NULL,
	CONSTRAINT iam_attribute_pk PRIMARY KEY (entity_id, name),
	CONSTRAINT iam_attribute_entity_fk FOREIGN KEY (entity_id) REFERENCES iam_entity (id)
);
CREATE INDEX iam_attribute_name_idx ON iam_attribute (name);

-- block: iam_credential
-- create-if-missing: SELECT id, user_id, user_kind, credential_type, label, credential_value, lookup_key, created, expires, last_used FROM iam_credential WHERE 1 = 0
-- user_kind is a fixed value so a credential can belong to a user and never to a group (decision 23).
-- A lookup_key is a key or certificate fingerprint, or a token hash.
CREATE TABLE iam_credential (
	id VARCHAR(36) NOT NULL,
	user_id VARCHAR(36) NOT NULL,
	user_kind VARCHAR(8) DEFAULT 'user' NOT NULL,
	credential_type VARCHAR(32) NOT NULL,
	label VARCHAR(128) DEFAULT NULL,
	credential_value VARCHAR(4000) NOT NULL,
	lookup_key VARCHAR(255) DEFAULT NULL,
	created TIMESTAMP NOT NULL,
	expires TIMESTAMP DEFAULT NULL,
	last_used TIMESTAMP DEFAULT NULL,
	CONSTRAINT iam_credential_pk PRIMARY KEY (id),
	CONSTRAINT iam_credential_user_fk FOREIGN KEY (user_id, user_kind) REFERENCES iam_entity (id, kind),
	CONSTRAINT iam_credential_user_ck CHECK (user_kind = 'user')
);
CREATE INDEX iam_credential_user_idx ON iam_credential (user_id);
CREATE INDEX iam_credential_lookup_idx ON iam_credential (lookup_key);

-- block: iam_grant
-- create-if-missing: SELECT entity_id, permission FROM iam_grant WHERE 1 = 0
CREATE TABLE iam_grant (
	entity_id VARCHAR(36) NOT NULL,
	permission VARCHAR(255) NOT NULL,
	CONSTRAINT iam_grant_pk PRIMARY KEY (entity_id, permission),
	CONSTRAINT iam_grant_entity_fk FOREIGN KEY (entity_id) REFERENCES iam_entity (id)
);

-- block: iam_schema_version
-- create-if-missing: SELECT version, applied FROM iam_schema_version WHERE 1 = 0
CREATE TABLE iam_schema_version (
	version INTEGER NOT NULL,
	applied TIMESTAMP NOT NULL,
	CONSTRAINT iam_schema_version_pk PRIMARY KEY (version)
);

-- block: iam_active_entity
-- create-if-missing: SELECT id, domain_id, kind, name, name_key, status_id FROM iam_active_entity WHERE 1 = 0
-- The one view every registry lookup goes through (decision 34): the entity must be active, and so must its
-- domain. A domain row has no domain above it, so it only has to be active itself.
CREATE VIEW iam_active_entity AS
SELECT e.id, e.domain_id, e.kind, e.name, e.name_key, e.status_id
FROM iam_entity e
JOIN iam_status es ON es.id = e.status_id
LEFT JOIN iam_entity d ON d.id = e.domain_id AND d.kind = 'domain'
LEFT JOIN iam_status ds ON ds.id = d.status_id
WHERE es.name = 'active' AND (e.kind = 'domain' OR ds.name = 'active');

-- block: iam_status_active
-- run-if-empty: SELECT id FROM iam_status WHERE name = 'active'
INSERT INTO iam_status (id, name, description) VALUES (1, 'active', 'Can log in and appears in lookups');

-- block: iam_status_inactive
-- run-if-empty: SELECT id FROM iam_status WHERE name = 'inactive'
INSERT INTO iam_status (id, name, description) VALUES (2, 'inactive', 'Switched off for now; can be made active again');

-- block: iam_status_deleted
-- run-if-empty: SELECT id FROM iam_status WHERE name = 'deleted'
INSERT INTO iam_status (id, name, description) VALUES (3, 'deleted', 'Removed; the record is kept and its name can be used again');

-- block: iam_status_locked
-- run-if-empty: SELECT id FROM iam_status WHERE name = 'locked'
INSERT INTO iam_status (id, name, description) VALUES (4, 'locked', 'Locked out, for example after failed logins');

-- block: iam_status_pending
-- run-if-empty: SELECT id FROM iam_status WHERE name = 'pending'
INSERT INTO iam_status (id, name, description) VALUES (5, 'pending', 'Waiting for approval or confirmation');

-- block: iam_schema_version_1
-- run-if-empty: SELECT version FROM iam_schema_version WHERE version = 1
INSERT INTO iam_schema_version (version, applied) VALUES (1, CURRENT_TIMESTAMP);
