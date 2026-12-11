/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 *
 */
package us.bringardner.parley.iam.registry.jdbc;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.UUID;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.DomainChanges;
import us.bringardner.parley.iam.domain.DomainChanges.Step;

/**
 * Carries out a {@link DomainChanges} on the database: every step on one connection in one
 * transaction, each step seeing what the earlier ones did, and all of it stored or none (iam2
 * decisions 61 to 63). A step finds a user or group by name among those that are not deleted,
 * whether they are active or not, because the application manages them all. The domain's own
 * status is not checked: an administrator can change a domain that is switched off.
 *
 * <p>What each step does to the tables:
 * <ul>
 * <li>create: a row in iam_entity, status active, with active_key set (decision 41)</li>
 * <li>delete: status deleted and active_key emptied in one update; nothing else is touched (decision 62)</li>
 * <li>set enabled: status active or inactive</li>
 * <li>attributes, memberships and grants: their own tables; a primary_group attribute names a group the
 * user is in and stores the group's id, and leaving that group removes it (decision 48)</li>
 * <li>password: replaces the user's one scram-sha-256 credential, made with the registry's iteration count (decision 63)</li>
 * </ul>
 */
final class DomainWriter {

	static final String PRIMARY_GROUP = "primary_group";
	/** The width of iam_attribute.name: room for alias. plus the longest address (254), with a margin */
	static final int MAX_ATTRIBUTE_NAME = 320;
	/** The width of iam_attribute.attribute_value */
	static final int MAX_ATTRIBUTE_VALUE = 4000;

	private final Db db;
	private final String domainId;

	DomainWriter(Db db, String domainId) {
		this.db = db;
		this.domainId = domainId;
	}

	/** A user or group as the entity table holds it. */
	private static final class Row {
		final String id;
		final String kind;
		final String name;
		final int statusId;

		Row(String id, String kind, String name, int statusId) {
			this.id = id;
			this.kind = kind;
			this.name = name;
			this.statusId = statusId;
		}

		boolean isUser() {
			return "user".equals(kind);
		}
	}

	void apply(DomainChanges changes) throws UserRegistryUnavailableException {
		if (changes == null) {
			throw new IllegalArgumentException("No changes");
		}
		if (changes.isEmpty()) {
			return;
		}
		db.write(con -> {
			for (Step step : changes.getSteps()) {
				try {
					run(con, step);
				} catch (IllegalArgumentException e) {
					throw new IllegalArgumentException(step + ": " + e.getMessage(), e);
				}
			}
			return null;
		});
	}

	private void run(Connection con, Step step) throws SQLException {
		String name = step.getName();
		switch (step.getAction()) {
		case CREATE_USER:
			create(con, "user", name);
			return;
		case CREATE_GROUP:
			create(con, "group", name);
			return;
		case DELETE: {
			Row row = find(con, name);
			if (row != null) {
				update(con, "UPDATE iam_entity SET status_id = ?, active_key = NULL WHERE id = ?",
						db.statusId(con, "deleted"), row.id);
			}
			return;
		}
		case SET_ATTRIBUTE:
			setAttribute(con, require(con, name), step.getAttribute(), step.getValue());
			return;
		case ADD_MEMBER:
			addMember(con, requireGroup(con, name), requireUser(con, step.getMember()));
			return;
		case REMOVE_MEMBER:
			removeMember(con, requireGroup(con, name), requireUser(con, step.getMember()));
			return;
		case SET_PASSWORD:
			setPassword(con, requireUser(con, name), step.getPassword());
			return;
		case REMOVE_PASSWORD:
			removePassword(con, requireUser(con, name));
			return;
		case SET_ENABLED: {
			Row row = require(con, name);
			int wanted = db.statusId(con, step.isEnabled() ? "active" : "inactive");
			if (row.statusId != wanted) {
				update(con, "UPDATE iam_entity SET status_id = ? WHERE id = ?", wanted, row.id);
			}
			return;
		}
		case GRANT:
			grant(con, require(con, name), step.getPermission());
			return;
		case REVOKE:
			update(con, "DELETE FROM iam_grant WHERE entity_id = ? AND LOWER(permission) = ?", require(con, name).id,
					Db.key(step.getPermission()));
			return;
		default:
			throw new IllegalArgumentException("Unknown step " + step.getAction());
		}
	}

	// ------------------------------------------------------------------ lookups

	/** @return the user or group with this name that is not deleted (active or not), or null */
	private Row find(Connection con, String name) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(
				"SELECT id, kind, name, status_id FROM iam_entity WHERE domain_id = ? AND active_key = ?")) {
			ps.setString(1, domainId);
			ps.setString(2, Db.key(name));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4)) : null;
			}
		}
	}

	private Row require(Connection con, String name) throws SQLException {
		Row row = find(con, name);
		if (row == null) {
			throw new IllegalArgumentException("No user or group " + name);
		}
		return row;
	}

	private Row requireUser(Connection con, String name) throws SQLException {
		Row row = find(con, name);
		if (row == null) {
			throw new IllegalArgumentException("No user " + name);
		}
		if (!row.isUser()) {
			throw new IllegalArgumentException(name + " is a group, not a user");
		}
		return row;
	}

	private Row requireGroup(Connection con, String name) throws SQLException {
		Row row = find(con, name);
		if (row == null) {
			throw new IllegalArgumentException("No group " + name);
		}
		if (row.isUser()) {
			throw new IllegalArgumentException(name + " is a user, not a group");
		}
		return row;
	}

	// ------------------------------------------------------------------ steps

	private void create(Connection con, String kind, String name) throws SQLException {
		if (name.length() > 255) {
			throw new IllegalArgumentException("The name is longer than 255 characters");
		}
		Row taken = find(con, name);
		if (taken != null) {
			throw new IllegalArgumentException("The name " + name + " is already used by a " + taken.kind);
		}
		update(con, "INSERT INTO iam_entity (id, domain_id, kind, name, name_key, active_key, status_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
				UUID.randomUUID().toString(), domainId, kind, name, Db.key(name), Db.key(name), db.statusId(con, "active"));
	}

	private void setAttribute(Connection con, Row row, String attribute, String value) throws SQLException {
		if (attribute.length() > MAX_ATTRIBUTE_NAME) {
			throw new IllegalArgumentException("The attribute name is longer than " + MAX_ATTRIBUTE_NAME + " characters");
		}
		if (value != null && value.length() > MAX_ATTRIBUTE_VALUE) {
			throw new IllegalArgumentException("The attribute value is longer than " + MAX_ATTRIBUTE_VALUE + " characters");
		}
		String stored = value;
		if (PRIMARY_GROUP.equals(attribute)) {
			if (!row.isUser()) {
				throw new IllegalArgumentException("Only a user has a primary group");
			}
			if (value != null) {
				Row group = requireGroup(con, value);
				if (!isMember(con, row.id, group.id)) {
					throw new IllegalArgumentException(row.name + " is not in the group " + value);
				}
				stored = group.id;
			}
		}
		if (stored == null) {
			update(con, "DELETE FROM iam_attribute WHERE entity_id = ? AND name = ?", row.id, attribute);
		} else if (update(con, "UPDATE iam_attribute SET attribute_value = ? WHERE entity_id = ? AND name = ?", stored,
				row.id, attribute) == 0) {
			update(con, "INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES (?, ?, ?)", row.id,
					attribute, stored);
		}
	}

	private boolean isMember(Connection con, String userId, String groupId) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(
				"SELECT 1 FROM iam_membership WHERE domain_id = ? AND user_id = ? AND group_id = ?")) {
			ps.setString(1, domainId);
			ps.setString(2, userId);
			ps.setString(3, groupId);
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next();
			}
		}
	}

	private void addMember(Connection con, Row group, Row user) throws SQLException {
		if (!isMember(con, user.id, group.id)) {
			update(con, "INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES (?, ?, ?)", domainId, user.id,
					group.id);
		}
	}

	private void removeMember(Connection con, Row group, Row user) throws SQLException {
		update(con, "DELETE FROM iam_membership WHERE domain_id = ? AND user_id = ? AND group_id = ?", domainId, user.id,
				group.id);
		// a user's primary group is one of its groups (decision 48)
		update(con, "DELETE FROM iam_attribute WHERE entity_id = ? AND name = ? AND attribute_value = ?", user.id,
				PRIMARY_GROUP, group.id);
	}

	private void setPassword(Connection con, Row user, char[] password) throws SQLException {
		String value = ScramPassword.create(password, db.getScramIterations()).format();
		removePassword(con, user);
		try (PreparedStatement ps = con.prepareStatement(
				"INSERT INTO iam_credential (id, user_id, credential_type, credential_value, created) VALUES (?, ?, ?, ?, ?)")) {
			ps.setString(1, UUID.randomUUID().toString());
			ps.setString(2, user.id);
			ps.setString(3, JdbcDomain.SCRAM);
			ps.setString(4, value);
			ps.setTimestamp(5, new Timestamp(System.currentTimeMillis()));
			ps.executeUpdate();
		}
	}

	private void removePassword(Connection con, Row user) throws SQLException {
		update(con, "DELETE FROM iam_credential WHERE user_id = ? AND credential_type = ?", user.id, JdbcDomain.SCRAM);
	}

	private void grant(Connection con, Row holder, String permission) throws SQLException {
		if (permission.length() > 255) {
			throw new IllegalArgumentException("The permission name is longer than 255 characters");
		}
		try (PreparedStatement ps = con
				.prepareStatement("SELECT 1 FROM iam_grant WHERE entity_id = ? AND LOWER(permission) = ?")) {
			ps.setString(1, holder.id);
			ps.setString(2, Db.key(permission));
			try (ResultSet rs = ps.executeQuery()) {
				if (rs.next()) {
					return;
				}
			}
		}
		update(con, "INSERT INTO iam_grant (entity_id, permission) VALUES (?, ?)", holder.id, permission);
	}

	/** @return how many rows the statement changed */
	private static int update(Connection con, String sql, Object... values) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(sql)) {
			for (int i = 0; i < values.length; i++) {
				if (values[i] instanceof Integer) {
					ps.setInt(i + 1, (Integer) values[i]);
				} else {
					ps.setString(i + 1, (String) values[i]);
				}
			}
			return ps.executeUpdate();
		}
	}
}
